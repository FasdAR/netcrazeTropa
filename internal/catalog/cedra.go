// Package catalog adapts Cedra's local snapshots to the application catalog port.
package catalog

import (
	"context"
	"fmt"

	"github.com/FasdAR/cedra"
	"github.com/FasdAR/netcrazeTropa/internal/app"
)

type snapshots struct{ dir string }

// Open prepares a catalog handle without accessing the network or snapshots.
func Open(dir string) (app.Catalog, error) {
	if dir == "" {
		return nil, fmt.Errorf("catalog directory is required")
	}
	return snapshots{dir}, nil
}

func (s snapshots) Sync(ctx context.Context) error {
	client, err := cedra.Open(cedra.Options{Dir: s.dir})
	if err != nil {
		return err
	}
	return client.Sync(ctx)
}

func (s snapshots) Lookup(service string, kind app.Kind) ([]string, error) {
	var dataKind cedra.DataKind
	switch kind {
	case app.Domain:
		dataKind = cedra.Domains
	case app.CIDR:
		dataKind = cedra.CIDR4
	default:
		return nil, fmt.Errorf("unsupported catalog type %q", kind)
	}
	client, err := cedra.Open(cedra.Options{Dir: s.dir})
	if err != nil {
		return nil, err
	}
	return client.Lookup(service, dataKind, cedra.SourceAll)
}
