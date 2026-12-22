package app

import (
	"context"
	"errors"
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

// Expected scopes verification: nil skips a kind, an empty slice checks deletion.
type Expected struct {
	Groups []DomainGroup
	Routes []netip.Prefix
}

type OpenRouter func(settings.Router) (Router, error)

var ErrMutationRejected = errors.New("router rejected configuration change")
var ErrSnapshotMismatch = errors.New("applied configuration differs")

// BackupRouter downloads the saved startup configuration for backup and updateService.
type BackupRouter interface {
	Startup(context.Context) ([]byte, error)
}

// AWGRouter previews and prepares updates without writing to the router.
type AWGRouter interface {
	DiffAWG(context.Context, string, string) (string, error)
	PrepareAWG(context.Context, string, string) (func(context.Context) error, error)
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
}
