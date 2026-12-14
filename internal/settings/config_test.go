package settings

import (
	"os"
	"path/filepath"
	"testing"
)

const sample = `routers:
  - name: home
    update: true
    url: https://router.example
    login: operator
    password: secret
    vpn:
      interfaceId: Wireguard1
      services-path: ./services.yaml
`

func configFile(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadRouterDoesNotFallBack(t *testing.T) {
	if _, err := LoadRouter(configFile(t, sample), "removed"); err == nil {
		t.Fatal("unknown router accepted")
	}
}

func TestServicesPathRelativeToConfig(t *testing.T) {
	path := configFile(t, sample)
	r, err := LoadRouter(path, "home")
	if err != nil {
		t.Fatal(err)
	}
	if r.ServicesPath != filepath.Join(filepath.Dir(path), "services.yaml") || r.InterfaceID != "Wireguard1" || !r.Update {
		t.Fatalf("unexpected selected router: %s %s", r.ServicesPath, r.InterfaceID)
	}
}

func TestRejectInvalidSettings(t *testing.T) {
	if _, err := LoadRouter(configFile(t, sample+"  - name: home\n"), "home"); err == nil {
		t.Fatal("duplicate router accepted")
	}
	if _, err := LoadServices(configFile(t, "services: {youtube: [ip]}\n")); err == nil {
		t.Fatal("unknown type accepted")
	}
	if _, err := LoadServices(configFile(t, "secrets: hidden\n")); err == nil {
		t.Fatal("unknown field accepted")
	}
}
