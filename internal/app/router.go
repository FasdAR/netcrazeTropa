package app

import (
	"context"
	"net/netip"

	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

type RouterInfo struct {
	Name, NDMS   string
	InterfaceIDs []string
}

type DNSBinding struct{ Name, InterfaceID string }
type DomainGroup struct {
	Name    string
	Domains []string
}

type OpenRouter func(settings.Router) (Router, error)

// Router is the part of the router API the workflows depend on.
type Router interface {
	Info(context.Context) (RouterInfo, error)
	DNSBindings(context.Context) ([]DNSBinding, error)
	DeleteDNS(context.Context, string, []string) error
	AddDNS(context.Context, string, []DomainGroup) error
	StaticRoutes(context.Context, string) ([]netip.Prefix, error)
	DeleteRoutes(context.Context, string, []netip.Prefix) error
	AddRoutes(context.Context, string, []netip.Prefix) error
	Save(context.Context) error
}
