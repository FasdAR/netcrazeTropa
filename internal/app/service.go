package app

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/settings"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

type Kind string

const (
	Domain          Kind = "domain"
	CIDR            Kind = "cidr"
	domainsPerGroup      = 300
	routesPerBatch       = 1024
)

type Catalog interface {
	Sync(context.Context) error
	// Lookup returns one result per service, in input order.
	Lookup(services []string, kind Kind, source settings.Source) ([]LookupResult, error)
}

type LookupResult struct {
	Service string
	Values  []string
}

type servicePlan struct {
	groups []DomainGroup
	routes []netip.Prefix
}

func (a *App) UpdateRepo(ctx context.Context) error {
	a.progress("Updating service catalog")
	if err := a.Catalog.Sync(ctx); err != nil {
		return fmt.Errorf("update service catalog: %w", err)
	}
	return nil
}

func (a *App) prepare(ctx context.Context, paths ...string) (servicePlan, error) {
	services, err := settings.LoadServices(paths...)
	if err != nil {
		return servicePlan{}, err
	}
	var plan servicePlan
	seenRoutes := map[netip.Prefix]bool{}
	seenDomains := map[string]bool{}
	for _, kind := range []Kind{Domain, CIDR} {
		results, err := a.lookupServiceValues(ctx, services, kind)
		if err != nil {
			return servicePlan{}, err
		}
		// Preserve YAML order even when services were looked up in different source batches.
		for _, service := range services {
			if !slices.Contains(service.Kinds, string(kind)) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return servicePlan{}, err
			}
			catalogValues := results[service.Name]
			values := catalogValues
			if service.Direct != nil {
				manual := service.Direct.Domains
				if kind == CIDR {
					manual = service.Direct.CIDRs
				}
				if len(manual) != 0 {
					values = slices.Concat(values, manual)
				}
			}
			if len(values) == 0 {
				a.progress("Warning: service %s (%s): no data, skipped", service.Name, kind)
				continue
			}
			switch kind {
			case Domain:
				groups, err := serviceDomainGroups(service.Name, values, len(catalogValues), seenDomains)
				if err != nil {
					return servicePlan{}, err
				}
				plan.groups = append(plan.groups, groups...)
			case CIDR:
				for _, value := range values {
					prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
					if err != nil || !prefix.Addr().Is4() {
						return servicePlan{}, fmt.Errorf("service %s: invalid IPv4 CIDR", service.Name)
					}
					prefix = prefix.Masked()
					if !seenRoutes[prefix] {
						plan.routes = append(plan.routes, prefix)
						seenRoutes[prefix] = true
					}
				}
			}
		}
	}
	// A covering route may appear in a later service. Never synthesize a wider route.
	plan.routes = slices.DeleteFunc(plan.routes, func(prefix netip.Prefix) bool {
		for bits := prefix.Bits() - 1; bits >= 0; bits-- {
			if seenRoutes[netip.PrefixFrom(prefix.Addr(), bits).Masked()] {
				return true
			}
		}
		return false
	})
	return plan, nil
}

func (a *App) lookupServiceValues(ctx context.Context, services []settings.Service, kind Kind) (map[string][]string, error) {
	queries := make(map[settings.Source][]string, 3)
	for _, service := range services {
		if !slices.Contains(service.Kinds, string(kind)) {
			continue
		}
		iplist := slices.Contains(service.Sources, settings.SourceIPList)
		v2fly := slices.Contains(service.Sources, settings.SourceV2Fly)
		var source settings.Source
		switch {
		case slices.Contains(service.Sources, settings.SourceAll) || iplist && v2fly:
			source = settings.SourceAll
		case iplist:
			source = settings.SourceIPList
		case v2fly:
			source = settings.SourceV2Fly
		default:
			continue // Direct-only services never need the catalog.
		}
		queries[source] = append(queries[source], service.Name)
	}
	values := make(map[string][]string)
	for _, source := range []settings.Source{settings.SourceAll, settings.SourceIPList, settings.SourceV2Fly} {
		names := queries[source]
		if len(names) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		results, err := a.Catalog.Lookup(names, kind, source)
		if err != nil {
			return nil, fmt.Errorf("lookup %s from %s for %v: %w", kind, source, names, err)
		}
		for _, result := range results {
			values[result.Service] = result.Values
		}
	}
	return values, nil
}

var serviceDomainProfile = idna.New(idna.MapForLookup(), idna.VerifyDNSLength(true))

func serviceDomainGroups(name string, values []string, catalogCount int, seen map[string]bool) ([]DomainGroup, error) {
	domains := make([]string, 0, len(values))
	for i, value := range values {
		direct := i >= catalogCount
		ascii, err := serviceDomainProfile.ToASCII(strings.TrimSpace(value))
		if err == nil {
			value = strings.TrimSuffix(ascii, ".")
		} else if direct {
			return nil, fmt.Errorf("service %s: invalid direct domain", name)
		}
		if direct {
			if _, err := netip.ParseAddr(value); err == nil {
				return nil, fmt.Errorf("service %s: invalid direct domain", name)
			}
		}
		domain, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(value))
		if err != nil {
			if direct {
				return nil, fmt.Errorf("service %s: invalid direct domain", name)
			}
			continue
		}
		if !seen[domain] {
			seen[domain] = true
			domains = append(domains, domain)
		}
	}
	var groups []DomainGroup
	for chunk := range slices.Chunk(domains, domainsPerGroup) {
		groups = append(groups, DomainGroup{Name: fmt.Sprintf("tropa_%s_%d", name, len(groups)+1), Domains: chunk})
	}
	return groups, nil
}

func (a *App) verifiedRouter(ctx context.Context, cfg settings.Router) (Router, error) {
	r, err := a.connect(cfg)
	if err != nil {
		return nil, err
	}
	info, err := a.readInfo(ctx, cfg, r)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(info.InterfaceIDs, cfg.InterfaceID) {
		return nil, fmt.Errorf("router %s: interface %q not found", cfg.Name, cfg.InterfaceID)
	}
	return r, nil
}

func (a *App) existingDNS(ctx context.Context, cfg settings.Router, r Router, groups []DomainGroup) ([]string, error) {
	a.progress("Reading DNS groups: %s/%s", cfg.Name, cfg.InterfaceID)
	bindings, err := r.DNSBindings(ctx)
	if err != nil {
		return nil, fmt.Errorf("router %s: read DNS groups: %w", cfg.Name, err)
	}
	target, foreign := map[string]bool{}, map[string]bool{}
	for _, b := range bindings {
		if b.InterfaceID == cfg.InterfaceID {
			target[b.Name] = true
		} else {
			foreign[b.Name] = true
		}
	}
	for _, group := range groups {
		if foreign[group.Name] {
			return nil, fmt.Errorf("router %s: DNS group %q already exists outside %s", cfg.Name, group.Name, cfg.InterfaceID)
		}
	}
	return slices.Sorted(maps.Keys(target)), nil
}

func (a *App) existingRoutes(ctx context.Context, cfg settings.Router, r Router) ([]netip.Prefix, error) {
	a.progress("Reading static routes: %s/%s", cfg.Name, cfg.InterfaceID)
	routes, err := r.StaticRoutes(ctx, cfg.InterfaceID)
	if err != nil {
		return nil, fmt.Errorf("router %s: read static routes: %w", cfg.Name, err)
	}
	return routes, nil
}

func (a *App) change(cfg settings.Router, stage string, run func() error) error {
	a.progress("%s: %s/%s", stage, cfg.Name, cfg.InterfaceID)
	if err := run(); err != nil {
		return fmt.Errorf("router %s/%s: %s: changes may have been partially applied: %w", cfg.Name, cfg.InterfaceID, stage, err)
	}
	return nil
}

func (a *App) deleteDNS(ctx context.Context, cfg settings.Router, r Router, names []string) error {
	if len(names) == 0 {
		return nil
	}
	return a.change(cfg, "Deleting DNS groups", func() error { return r.DeleteDNS(ctx, cfg.InterfaceID, names) })
}

func (a *App) deleteRoutes(ctx context.Context, cfg settings.Router, r Router, routes []netip.Prefix) error {
	if len(routes) == 0 {
		return nil
	}
	return a.change(cfg, "Deleting static routes", func() error { return r.DeleteRoutes(ctx, cfg.InterfaceID, routes) })
}

func (a *App) UpdateService(ctx context.Context, routerName string) error {
	cfg, err := a.loadRouter(routerName)
	if err != nil {
		return err
	}
	a.progress("Reading service data: %s", cfg.Name)
	plan, err := a.prepare(ctx, cfg.ServicesPaths...)
	if err != nil {
		return fmt.Errorf("router %s: prepare update: %w", cfg.Name, err)
	}
	if len(plan.groups) == 0 && len(plan.routes) == 0 {
		a.progress("No service data to apply: %s (router unchanged)", cfg.Name)
		return nil
	}
	r, err := a.verifiedRouter(ctx, cfg)
	if err != nil {
		return err
	}
	var oldDNS []string
	var oldRoutes []netip.Prefix
	if len(plan.groups) > 0 {
		oldDNS, err = a.existingDNS(ctx, cfg, r, plan.groups)
		if err != nil {
			return err
		}
	}
	if len(plan.routes) > 0 {
		oldRoutes, err = a.existingRoutes(ctx, cfg, r)
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := a.createBackup(ctx, cfg.Name, r)
	if err != nil {
		return fmt.Errorf("router %s: backup failed; update not started: %w", cfg.Name, err)
	}
	if err = ctx.Err(); err == nil {
		err = a.applyService(ctx, cfg, r, plan, oldDNS, oldRoutes)
	}
	if err != nil {
		return fmt.Errorf("update failed (backup: %s): %w", file.Path, err)
	}
	return nil
}

func (a *App) applyService(ctx context.Context, cfg settings.Router, r Router, plan servicePlan, oldDNS []string, oldRoutes []netip.Prefix) error {
	if err := a.deleteDNS(ctx, cfg, r, oldDNS); err != nil {
		return err
	}
	if len(plan.groups) > 0 {
		if err := a.change(cfg, "Adding DNS groups", func() error { return r.AddDNS(ctx, cfg.InterfaceID, plan.groups) }); err != nil {
			return err
		}
	}
	if err := a.deleteRoutes(ctx, cfg, r, oldRoutes); err != nil {
		return err
	}
	for batch := range slices.Chunk(plan.routes, routesPerBatch) {
		if err := a.change(cfg, "Adding static routes", func() error { return r.AddRoutes(ctx, cfg.InterfaceID, batch) }); err != nil {
			return err
		}
	}
	return a.saveVerified(ctx, cfg, r, Expected{Groups: plan.groups, Routes: plan.routes})
}

func (a *App) DeleteInterfaceData(ctx context.Context, routerName string, kind Kind) error {
	if kind != Domain && kind != CIDR {
		return fmt.Errorf("expected domain or cidr")
	}
	cfg, err := a.loadRouter(routerName)
	if err != nil {
		return err
	}
	r, err := a.verifiedRouter(ctx, cfg)
	if err != nil {
		return err
	}
	var want Expected
	if kind == Domain {
		want.Groups = []DomainGroup{}
		names, err := a.existingDNS(ctx, cfg, r, nil)
		if err != nil || len(names) == 0 {
			return err
		}
		if err := a.deleteDNS(ctx, cfg, r, names); err != nil {
			return err
		}
	} else {
		want.Routes = []netip.Prefix{}
		routes, err := a.existingRoutes(ctx, cfg, r)
		if err != nil || len(routes) == 0 {
			return err
		}
		if err := a.deleteRoutes(ctx, cfg, r, routes); err != nil {
			return err
		}
	}
	return a.saveVerified(ctx, cfg, r, want)
}

func (a *App) saveVerified(ctx context.Context, cfg settings.Router, r Router, want Expected) error {
	if err := a.change(cfg, "Verifying applied configuration before save", func() error { return r.VerifyLive(ctx, cfg.InterfaceID, want) }); err != nil {
		return err
	}
	return a.change(cfg, "Saving configuration", func() error { return r.Save(ctx) })
}
