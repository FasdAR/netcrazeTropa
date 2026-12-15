package keenetic

import (
	"context"
	"fmt"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	models "github.com/noksa/gokeenapi/pkg/gokeenrestapimodels"
)

func (*client) DNSBindings(ctx context.Context) ([]app.DNSBinding, error) {
	groups, err := get[models.ObjectGroupFqdnResponse](ctx, "/rci/object-group/fqdn")
	if err != nil {
		return nil, err
	}
	routes, err := get[models.DnsProxyRouteResponse](ctx, "/rci/dns-proxy/route")
	if err != nil {
		return nil, err
	}
	bound := map[string]bool{}
	var result []app.DNSBinding
	for _, route := range routes {
		if route.Group == "" || route.Interface == "" {
			return nil, fmt.Errorf("invalid DNS route binding returned by router")
		}
		bound[route.Group] = true
		result = append(result, app.DNSBinding{Name: route.Group, InterfaceID: route.Interface})
	}
	for name := range groups {
		if !bound[name] {
			result = append(result, app.DNSBinding{Name: name})
		}
	}
	return result, nil
}

func (c *client) DeleteDNS(ctx context.Context, iface string, names []string) error {
	if err := c.checkScope(iface); err != nil {
		return err
	}
	bindings, err := c.DNSBindings(ctx)
	if err != nil {
		return err
	}
	target, other := map[string]bool{}, map[string]bool{}
	for _, b := range bindings {
		if b.InterfaceID == iface {
			target[b.Name] = true
		} else {
			other[b.Name] = true
		}
	}
	var unlink []string
	seen := map[string]bool{}
	for _, name := range names {
		if !target[name] || seen[name] {
			continue
		}
		if !token.MatchString(name) {
			return fmt.Errorf("unsupported DNS group name on selected interface")
		}
		seen[name] = true
		unlink = append(unlink, fmt.Sprintf("no dns-proxy route object-group %s %s", name, iface))
	}
	if len(unlink) == 0 {
		return nil
	}
	if err := execute(ctx, unlink); err != nil {
		return err
	}
	bindings, err = c.DNSBindings(ctx)
	if err != nil {
		return fmt.Errorf("verify DNS bindings after deletion: %w", err)
	}
	for _, b := range bindings {
		if !seen[b.Name] {
			continue
		}
		if b.InterfaceID == iface {
			return fmt.Errorf("%w: DNS group %q is still bound to %s", app.ErrSnapshotMismatch, b.Name, iface)
		}
		if b.InterfaceID != "" {
			other[b.Name] = true
		}
	}
	// Use the original target bindings: an unlinked object may no longer
	// be listed by RCI, but still needs an explicit deletion command.
	var drop []string
	dropped := map[string]bool{}
	for _, name := range names {
		if !seen[name] || other[name] || dropped[name] {
			continue
		}
		drop = append(drop, "no object-group fqdn "+name)
		dropped[name] = true
	}
	if len(drop) == 0 {
		return nil
	}
	if err := execute(ctx, drop); err != nil {
		return err
	}
	bindings, err = c.DNSBindings(ctx)
	if err != nil {
		return fmt.Errorf("verify DNS groups after deletion: %w", err)
	}
	for _, b := range bindings {
		if dropped[b.Name] {
			return fmt.Errorf("%w: DNS group %q still exists after deletion", app.ErrSnapshotMismatch, b.Name)
		}
	}
	return nil
}

func (c *client) AddDNS(ctx context.Context, iface string, groups []app.DomainGroup) error {
	if err := c.checkScope(iface); err != nil {
		return err
	}
	bindings, err := c.DNSBindings(ctx)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for _, b := range bindings {
		names[b.Name] = true
	}
	var objects, bind []string
	for _, group := range groups {
		if !token.MatchString(group.Name) || names[group.Name] {
			return fmt.Errorf("invalid or already existing DNS group name")
		}
		names[group.Name] = true
		objects = append(objects, "object-group fqdn "+group.Name)
		for _, domain := range group.Domains {
			// The app validates FQDN syntax; the adapter also blocks unsafe command arguments.
			if !token.MatchString(domain) || !strings.Contains(domain, ".") {
				return fmt.Errorf("invalid FQDN argument")
			}
			objects = append(objects, fmt.Sprintf("object-group fqdn %s include %s", group.Name, domain))
		}
		bind = append(bind, fmt.Sprintf("dns-proxy route object-group %s %s auto", group.Name, iface))
	}
	if err := execute(ctx, objects); err != nil {
		return err
	}
	return execute(ctx, bind)
}
