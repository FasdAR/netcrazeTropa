package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/FasdAR/netcrazeTropa/internal/settings"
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
	Lookup(services []string, kind Kind) ([]LookupResult, error)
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
	if _, err := a.active(); err != nil {
		return err
	}
	a.progress("Updating service catalog")
	if err := a.Catalog.Sync(ctx); err != nil {
		return fmt.Errorf("update service catalog: %w", err)
	}
	return nil
}

func (a *App) prepare(ctx context.Context, path string) (servicePlan, error) {
	services, err := settings.LoadServices(path)
	if err != nil {
		return servicePlan{}, err
	}
	queries := make(map[Kind][]string, 2)
	for _, service := range services {
		for _, kind := range service.Kinds {
			queries[Kind(kind)] = append(queries[Kind(kind)], service.Name)
		}
	}
	var plan servicePlan
	seenRoutes := map[netip.Prefix]bool{}
	seenDomains := map[string]bool{}
	for _, kind := range []Kind{Domain, CIDR} {
		names := queries[kind]
		if len(names) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return servicePlan{}, err
		}
		results, err := a.Catalog.Lookup(names, kind)
		if err != nil {
			return servicePlan{}, fmt.Errorf("lookup %s for %v: %w", kind, names, err)
		}
		for _, result := range results {
			if err := ctx.Err(); err != nil {
				return servicePlan{}, err
			}
			if len(result.Values) == 0 {
				a.progress("Warning: service %s (%s): no data, skipped", result.Service, kind)
				continue
			}
			switch kind {
			case Domain:
				domains := make([]string, 0, len(result.Values))
				for _, domain := range result.Values {
					if domain == "" || seenDomains[domain] {
						continue
					}
					seenDomains[domain] = true
					domains = append(domains, domain)
				}
				n := 1
				for chunk := range slices.Chunk(domains, domainsPerGroup) {
					plan.groups = append(plan.groups, DomainGroup{Name: fmt.Sprintf("tropa_%s_%d", result.Service, n), Domains: chunk})
					n++
				}
			case CIDR:
				for _, value := range result.Values {
					prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
					if err != nil || !prefix.Addr().Is4() {
						return servicePlan{}, fmt.Errorf("service %s: invalid IPv4 CIDR %q", result.Service, value)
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
	return plan, nil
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

func (a *App) UpdateService(ctx context.Context) error {
	cfg, err := a.active()
	if err != nil {
		return err
	}
	if !cfg.Update {
		a.progress("Updates disabled for router %s", cfg.Name)
		return nil
	}
	a.progress("Reading service data: %s", cfg.Name)
	plan, err := a.prepare(ctx, cfg.ServicesPath)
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
	recovery, ok := r.(RecoveryRouter)
	if !ok {
		return errors.New("router does not support full configuration backups")
	}
	file, rollbackAllowed, err := a.createBackup(ctx, cfg.Name, recovery)
	if err != nil {
		return fmt.Errorf("router %s: backup failed; update not started: %w", cfg.Name, err)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	err = a.applyService(ctx, cfg, r, plan, oldDNS, oldRoutes)
	if err == nil {
		return nil
	}
	if !rollbackAllowed {
		return fmt.Errorf("update failed (backup: %s; automatic rollback disabled: original running-config unavailable): %w", file.Path, err)
	}
	return a.recoverUpdate(ctx, recovery, file, err)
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

func (a *App) DeleteInterfaceData(ctx context.Context, kind Kind) error {
	if kind != Domain && kind != CIDR {
		return fmt.Errorf("expected domain or cidr")
	}
	cfg, err := a.active()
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
	if err := a.change(cfg, "Saving configuration", func() error { return r.Save(ctx) }); err != nil {
		return err
	}
	a.progress("Checking startup-config: %s/%s", cfg.Name, cfg.InterfaceID)
	err := waitForStartup(ctx, r, cfg.InterfaceID, want)
	if errors.Is(err, ErrStartupUnsupported) {
		a.progress("Warning: startup-config export unsupported; save not verified")
		return nil
	}
	if err != nil {
		return fmt.Errorf("router %s/%s: save accepted but startup-config not verified: %w", cfg.Name, cfg.InterfaceID, err)
	}
	a.progress("Verified startup-config: %s/%s", cfg.Name, cfg.InterfaceID)
	return nil
}

var ErrStartupUnsupported = errors.New("startup-config export unsupported")
var ErrSnapshotMismatch = errors.New("saved configuration differs")

func waitForStartup(ctx context.Context, r Router, iface string, want Expected) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var last error
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(err, last)
		}
		// The retry timer can fire before the deadline callback at the same instant.
		if !time.Now().Before(deadline) {
			return errors.Join(context.DeadlineExceeded, last)
		}
		last = r.VerifyStartup(ctx, iface, want)
		if !errors.Is(last, ErrSnapshotMismatch) {
			return last
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), last)
		case <-time.After(time.Second):
		}
	}
}
