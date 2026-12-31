// Package catalog adapts Cedra's local snapshots to the application catalog port.
package catalog

import (
	"context"
	"fmt"

	"github.com/FasdAR/cedra"
	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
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

func (s snapshots) Lookup(services []string, kind app.Kind, source settings.Source) ([]app.LookupResult, error) {
	var dataKind cedra.DataKind
	switch kind {
	case app.Domain:
		dataKind = cedra.Domains
	case app.CIDR:
		dataKind = cedra.CIDR4
	default:
		return nil, fmt.Errorf("unsupported catalog type %q", kind)
	}
	var catalogSource cedra.Source
	switch source {
	case settings.SourceIPList:
		catalogSource = cedra.SourceIPList
	case settings.SourceV2Fly:
		catalogSource = cedra.SourceV2Fly
	case settings.SourceAll:
		catalogSource = cedra.SourceAll
	default:
		return nil, fmt.Errorf("unsupported catalog source %q", source)
	}
	client, err := cedra.Open(cedra.Options{Dir: s.dir})
	if err != nil {
		return nil, err
	}
	results, err := client.Lookup(services, dataKind, catalogSource)
	if err != nil {
		return nil, err
	}
	out := make([]app.LookupResult, 0, len(results))
	for _, result := range results {
		out = append(out, app.LookupResult{Service: result.Service, Values: result.Values})
	}
	return out, nil
}
