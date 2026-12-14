package cli

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

func TestInitRequiresRouterEvenForSingleEntry(t *testing.T) {
	a := &app.App{Open: func(settings.Router) (app.Router, error) { t.Fatal("opened router without --router"); return nil, nil }}
	cmd := NewRoot(a, io.Discard, io.Discard)
	cmd.SetArgs([]string{"init", "config.yaml"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "router") {
		t.Fatalf("expected required router error, got %v", err)
	}
}

type deleteRouter struct{ app.Router }

func (deleteRouter) Info(context.Context) (app.RouterInfo, error) {
	return app.RouterInfo{InterfaceIDs: []string{"Wireguard1"}}, nil
}
func (deleteRouter) DNSBindings(context.Context) ([]app.DNSBinding, error)        { return nil, nil }
func (deleteRouter) StaticRoutes(context.Context, string) ([]netip.Prefix, error) { return nil, nil }

func TestDeleteFlags(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(`routers:
  - name: home
    url: https://router.example
    login: user
    password: secret
    vpn: {interfaceId: Wireguard1, services-path: missing.yaml}
`), 0600); err != nil {
		t.Fatal(err)
	}
	state := settings.StateFile{Path: filepath.Join(dir, "selection.json")}
	if err := state.Save(settings.Selection{ConfigPath: path, RouterName: "home"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		args  []string
		valid bool
	}{
		{name: "neither"}, {name: "both", args: []string{"--domains", "--cidr"}}, {name: "router forbidden", args: []string{"--domains", "--router", "home"}},
		{name: "domains", args: []string{"--domains"}, valid: true}, {name: "cidr", args: []string{"--cidr"}, valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opens := 0
			a := &app.App{State: state, Open: func(settings.Router) (app.Router, error) { opens++; return deleteRouter{}, nil }}
			root := NewRoot(a, io.Discard, io.Discard)
			root.SetArgs(append([]string{"deleteInterfaceData"}, tc.args...))
			if err := root.Execute(); (err == nil) != tc.valid || (opens == 1) != tc.valid {
				t.Fatalf("valid=%v opens=%d err=%v", tc.valid, opens, err)
			}
		})
	}
}

func TestInfoPrintsRouterAndInterfaces(t *testing.T) {
	var out bytes.Buffer
	if err := printInfo(&out, app.RouterInfo{Name: "Keenetic", NDMS: "5.1", InterfaceIDs: []string{"Wireguard1"}}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Keenetic", "5.1", "Wireguard1"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("missing %s: %s", s, &out)
		}
	}
}
