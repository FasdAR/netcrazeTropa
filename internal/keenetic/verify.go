package keenetic

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	models "github.com/noksa/gokeenapi/pkg/gokeenrestapimodels"
)

type snapshot struct {
	groups map[string][]string
	routes []netip.Prefix
}

func set[T comparable](values []T) map[T]bool {
	result := make(map[T]bool, len(values))
	for _, v := range values {
		result[v] = true
	}
	return result
}

func (s snapshot) compare(want app.Expected) error {
	if want.Groups != nil {
		if len(s.groups) != len(want.Groups) {
			return fmt.Errorf("DNS bindings: got %d, expected %d", len(s.groups), len(want.Groups))
		}
		for _, group := range want.Groups {
			domains, ok := s.groups[group.Name]
			if !ok || !maps.Equal(set(domains), set(group.Domains)) {
				return fmt.Errorf("DNS binding or domains differ for %s", group.Name)
			}
		}
	}
	if want.Routes != nil && !maps.Equal(set(s.routes), set(want.Routes)) {
		return fmt.Errorf("static routes differ: got %d, expected %d", len(s.routes), len(want.Routes))
	}
	return nil
}

func (c *client) VerifyLive(ctx context.Context, iface string, want app.Expected) error {
	if err := c.checkScope(iface); err != nil {
		return err
	}
	var s snapshot
	if want.Groups != nil {
		groups, err := get[models.ObjectGroupFqdnResponse](ctx, "/rci/object-group/fqdn")
		if err != nil {
			return err
		}
		bindings, err := get[models.DnsProxyRouteResponse](ctx, "/rci/dns-proxy/route")
		if err != nil {
			return err
		}
		s.groups = make(map[string][]string)
		for _, b := range bindings {
			if b.Group == "" || b.Interface == "" {
				return fmt.Errorf("invalid DNS binding")
			}
			if b.Interface != iface {
				continue
			}
			g, ok := groups[b.Group]
			if !ok {
				return fmt.Errorf("bound DNS group missing")
			}
			domains := make([]string, len(g.Include))
			for i, d := range g.Include {
				domains[i] = strings.ToLower(strings.TrimSuffix(d.Address, "."))
			}
			s.groups[b.Group] = domains
		}
	}
	if want.Routes != nil {
		routes, err := c.StaticRoutes(ctx, iface)
		if err != nil {
			return err
		}
		s.routes = routes
	}
	if err := s.compare(want); err != nil {
		return fmt.Errorf("%w: %w", app.ErrSnapshotMismatch, err)
	}
	return nil
}
