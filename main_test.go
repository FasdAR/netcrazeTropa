package main

import (
	"bytes"
	"context"
	"errors"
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

func TestCatalogReadsCedraDirectoryBesideExecutable(t *testing.T) {
	t.Chdir(t.TempDir())
	bin := filepath.Join(t.TempDir(), "bin")
	catalogDir := filepath.Join(bin, "cedra")
	if err := os.MkdirAll(catalogDir, 0700); err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]string{
		"iplist.json": `{"example.org":{"name":"example.org","group":"example","domains":["example.org"]}}`,
		"v2fly.yml":   "lists:\n  - name: example\n    length: 1\n    rules:\n      - 'domain:example.net'\n",
	}
	for name, data := range fixtures {
		if err := os.WriteFile(filepath.Join(catalogDir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := userCatalog{executable: func() (string, error) { return filepath.Join(bin, "tropa"), nil }}
	got, err := c.Lookup([]string{"example"}, app.Domain, settings.SourceIPList)
	if err != nil || len(got) != 1 || got[0].Service != "example" || !slices.Equal(got[0].Values, []string{"example.org"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestDetailError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	executable := func() (string, error) { return filepath.Join(dir, "tropa"), nil }
	if err := os.WriteFile(path, []byte("routers:\n  - privateField: value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"info", "--router", "home"}
	for _, tc := range []struct {
		args   []string
		detail bool
	}{
		{append([]string{"--detailError"}, args...), true},
		{append(args, "--detailError"), true},
		{append(args, "--detailError=false"), false},
		{args, false},
	} {
		var stderr bytes.Buffer
		err := run(t.Context(), tc.args, io.Discard, &stderr, nil, executable)
		if err == nil || !strings.Contains(err.Error(), "invalid YAML") || strings.Contains(err.Error(), "privateField") != tc.detail {
			t.Fatalf("args %v: unexpected error: %v", tc.args, err)
		}
		if strings.Contains(stderr.String(), "sensitive information") != tc.detail {
			t.Fatalf("args %v: unexpected warning: %q", tc.args, stderr.String())
		}
	}
}

func TestRouterSwitchAcrossInvocations(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(t.TempDir())
	executable := func() (string, error) { return filepath.Join(dir, "tropa"), nil }
	if err := os.WriteFile("config.yaml", []byte("not: the router config\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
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
	for _, name := range []string{"home", "office"} {
		out.Reset()
		if err := run(t.Context(), []string{"info", "--router", name}, &out, io.Discard, open, executable); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(calls, []string{"https://home.example", "https://office.example"}) || !strings.Contains(out.String(), "https://office.example") || strings.Contains(out.String(), "https://home.example") {
		t.Fatalf("endpoints: %v, info: %s", calls, &out)
	}
}

func TestRouterSelectionErrors(t *testing.T) {
	for _, tc := range []struct{ name, yaml, want string }{
		{name: "missing config", want: "config.yaml"},
		{name: "unknown router", yaml: "routers: [{name: office}]", want: `router "home" not found`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.yaml != "" {
				if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(tc.yaml), 0600); err != nil {
					t.Fatal(err)
				}
			}
			open := func(settings.Router) (app.Router, error) {
				t.Fatal("opened router without a valid config entry")
				return nil, nil
			}
			executable := func() (string, error) { return filepath.Join(dir, "tropa"), nil }
			err := run(t.Context(), []string{"info", "--router", "home"}, io.Discard, io.Discard, open, executable)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestHelpWithoutExecutable(t *testing.T) {
	var out bytes.Buffer
	executable := func() (string, error) { return "", errors.New("executable unavailable") }
	if err := run(t.Context(), []string{"help"}, &out, io.Discard, nil, executable); err != nil || !strings.Contains(out.String(), "Available Commands:") {
		t.Fatalf("help failed: %v; output: %s", err, &out)
	}
}
