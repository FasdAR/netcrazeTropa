package app

import (
	"context"
	"net/netip"
	"time"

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

// Expected scopes verification: nil skips a kind, an empty slice checks deletion.
type Expected struct {
	Groups []DomainGroup
	Routes []netip.Prefix
}

type OpenRouter func(settings.Router) (Router, error)

// RecoveryRouter transfers original startup bytes. Running returns CLI text for comparison only.
type RecoveryRouter interface {
	Startup(context.Context) ([]byte, error)
	Running(context.Context) ([]byte, error)
	UploadStartup(context.Context, []byte) error
	Uptime(context.Context) (time.Duration, error)
	Reboot(context.Context) error
}

// Router is the part of the router API the workflows depend on.
type Router interface {
	Info(context.Context) (RouterInfo, error)
	DNSBindings(context.Context) ([]DNSBinding, error)
	DeleteDNS(context.Context, string, []string) error
	AddDNS(context.Context, string, []DomainGroup) error
	StaticRoutes(context.Context, string) ([]netip.Prefix, error)
	DeleteRoutes(context.Context, string, []netip.Prefix) error
	AddRoutes(context.Context, string, []netip.Prefix) error
	VerifyLive(context.Context, string, Expected) error
	Save(context.Context) error
	VerifyStartup(context.Context, string, Expected) error
}
