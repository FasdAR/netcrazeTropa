package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

type endpoint struct {
	app.Router
	url string
}

func (e endpoint) Info(context.Context) (app.RouterInfo, error) {
	return app.RouterInfo{Name: e.url, NDMS: "5.1", InterfaceIDs: []string{"Wireguard1"}}, nil
}

func TestRouterSwitchAcrossInvocations(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Setenv("APPDATA", filepath.Join(dir, "config"))
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "cache"))
	path := filepath.Join(dir, "routers.yaml")
	if err := os.WriteFile(path, []byte(`routers:
  - name: home
    url: https://home.example
    login: operator
    password: secret
    vpn: {interfaceId: Wireguard1, services-path: missing.yaml}
  - name: office
    url: https://office.example
    login: operator
    password: secret
    vpn: {interfaceId: Wireguard1, services-path: missing.yaml}
`), 0600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	open := func(cfg settings.Router) (app.Router, error) {
		calls = append(calls, cfg.URL)
		return endpoint{url: cfg.URL}, nil
	}
	var out bytes.Buffer
	for _, args := range [][]string{{"init", path, "--router", "home"}, {"init", path, "--router", "office"}, {"info"}} {
		out.Reset()
		if err := run(t.Context(), args, &out, io.Discard, open); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(calls, []string{"https://home.example", "https://office.example", "https://office.example"}) || !strings.Contains(out.String(), "https://office.example") || strings.Contains(out.String(), "https://home.example") {
		t.Fatalf("endpoints: %v, info: %s", calls, &out)
	}
}
