package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

const twoRouters = `routers:
  - name: home
    update: true
    url: https://home.example
    login: operator
    password: secret
    vpn: {interfaceId: Wireguard1, services-path: services.yaml}
  - name: office
    url: https://office.example
    login: operator
    password: secret
    vpn: {interfaceId: Wireguard2, services-path: services.yaml}
`

type infoRouter struct {
	Router
	info RouterInfo
	err  error
}

func (r infoRouter) Info(context.Context) (RouterInfo, error) { return r.info, r.err }

func setup(t *testing.T) (*App, string, *[]string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(twoRouters), 0600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	a := &App{State: settings.StateFile{Path: filepath.Join(dir, "selection.json")}, Open: func(r settings.Router) (Router, error) {
		calls = append(calls, r.Name)
		if r.Name == "office" {
			return infoRouter{err: errors.New("offline")}, nil
		}
		return infoRouter{info: RouterInfo{Name: "Keenetic", NDMS: "5.1", InterfaceIDs: []string{"Wireguard1", "GigabitEthernet0"}}}, nil
	}}
	return a, path, &calls
}

func TestInitSwitchPreservesSelectionOnFailure(t *testing.T) {
	a, path, _ := setup(t)
	if _, err := a.Init(t.Context(), path, "home"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Init(t.Context(), path, "office"); err == nil {
		t.Fatal("offline router selected")
	}
	s, err := a.State.Load()
	if err != nil || s.RouterName != "home" || s.ConfigPath != path {
		t.Fatalf("selection: %+v, %v", s, err)
	}
}

func TestInfoOnlyUsesActiveRouter(t *testing.T) {
	a, path, calls := setup(t)
	if _, err := a.Init(t.Context(), path, "home"); err != nil {
		t.Fatal(err)
	}
	info, err := a.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*calls, []string{"home", "home"}) || info.NDMS != "5.1" || !slices.Equal(info.InterfaceIDs, []string{"GigabitEthernet0", "Wireguard1"}) {
		t.Fatalf("calls %v, info %+v", *calls, info)
	}
}
