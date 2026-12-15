package keenetic

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/FasdAR/netcrazeTropa/internal/app"

	models "github.com/noksa/gokeenapi/pkg/gokeenrestapimodels"
)

type routeRow struct {
	models.RciIpRoute
	Dynamic bool `json:"dynamic"`
}

type staticRoute struct {
	prefix      netip.Prefix
	destination string
}

func (c *client) routeRows(ctx context.Context, iface string) ([]staticRoute, error) {
	if err := c.checkScope(iface); err != nil {
		return nil, err
	}
	rows, err := get[[]routeRow](ctx, "/rci/ip/route")
	if err != nil {
		return nil, err
	}
	var routes []staticRoute
	for _, row := range rows {
		// Auto is a next-hop option on a configured route, not a dynamic route.
		if row.Interface != iface || row.Dynamic {
			continue
		}
		switch {
		case row.Host != "" && row.Network == "":
			addr, err := netip.ParseAddr(row.Host)
			if err != nil || !addr.Is4() {
				return nil, fmt.Errorf("unsupported static host route on %s", iface)
			}
			routes = append(routes, staticRoute{netip.PrefixFrom(addr, 32), addr.String()})
		case row.Network != "" && row.Host == "":
			addr, err := netip.ParseAddr(row.Network)
			mask, maskErr := netip.ParseAddr(row.Mask)
			if err != nil || maskErr != nil || !addr.Is4() || !mask.Is4() {
				return nil, fmt.Errorf("unsupported static network route on %s", iface)
			}
			maskBytes := mask.As4()
			ones, bits := net.IPMask(maskBytes[:]).Size()
			if bits != 32 {
				return nil, fmt.Errorf("invalid static route mask on %s", iface)
			}
			routes = append(routes, staticRoute{netip.PrefixFrom(addr, ones).Masked(), addr.String() + " " + mask.String()})
		default:
			return nil, fmt.Errorf("ambiguous static route on %s", iface)
		}
	}
	return routes, nil
}

func (c *client) StaticRoutes(ctx context.Context, iface string) ([]netip.Prefix, error) {
	routes, err := c.routeRows(ctx, iface)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		prefixes = append(prefixes, r.prefix)
	}
	return prefixes, nil
}

func (c *client) DeleteRoutes(ctx context.Context, iface string, prefixes []netip.Prefix) error {
	rows, err := c.routeRows(ctx, iface)
	if err != nil {
		return err
	}
	wanted := map[netip.Prefix]bool{}
	for _, p := range prefixes {
		wanted[p] = true
	}
	var commands []string
	seen := map[string]bool{}
	for _, row := range rows {
		if wanted[row.prefix] && !seen[row.destination] {
			commands = append(commands, "no ip route "+row.destination+" "+iface)
			seen[row.destination] = true
		}
	}
	if len(commands) == 0 {
		return nil
	}
	if err := execute(ctx, commands); err != nil {
		return err
	}
	remaining, err := c.routeRows(ctx, iface)
	if err != nil {
		return fmt.Errorf("verify static routes after deletion: %w", err)
	}
	for _, row := range remaining {
		if wanted[row.prefix] {
			return fmt.Errorf("%w: static route %s is still configured on %s", app.ErrSnapshotMismatch, row.prefix, iface)
		}
	}
	return nil
}

func (c *client) AddRoutes(ctx context.Context, iface string, prefixes []netip.Prefix) error {
	if err := c.checkScope(iface); err != nil {
		return err
	}
	commands := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() {
			return fmt.Errorf("unsupported IPv4 route")
		}
		p = p.Masked()
		mask := net.IP(net.CIDRMask(p.Bits(), 32))
		commands = append(commands, fmt.Sprintf("ip route %s %s %s auto", p.Addr(), mask, iface))
	}
	return execute(ctx, commands)
}
