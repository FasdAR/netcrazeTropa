package cli

import (
	"bytes"
	"io"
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

func TestInfoPrintsRouterAndInterfaces(t *testing.T) {
	var out bytes.Buffer
	printInfo(&out, app.RouterInfo{Name: "Keenetic", NDMS: "5.1", InterfaceIDs: []string{"Wireguard1"}})
	for _, s := range []string{"Keenetic", "5.1", "Wireguard1"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("missing %s: %s", s, &out)
		}
	}
}
