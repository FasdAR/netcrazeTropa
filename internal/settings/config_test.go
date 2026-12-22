package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `routers:
  - name: home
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

func TestLoadRouterRejectsRemovedUpdateField(t *testing.T) {
	data := strings.Replace(sample, "  - name: home\n", "  - name: home\n    update: true\n", 1)
	if _, err := LoadRouter(configFile(t, data), "home"); err == nil || !strings.Contains(err.Error(), "invalid YAML") {
		t.Fatalf("expected removed update field to be rejected, got %v", err)
	}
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
	if r.ServicesPath != filepath.Join(filepath.Dir(path), "services.yaml") || r.InterfaceID != "Wireguard1" {
		t.Fatalf("unexpected selected router: %s %s", r.ServicesPath, r.InterfaceID)
	}
}

func TestRouterToken(t *testing.T) {
	data := strings.Replace(sample, "login: operator\n    password: secret", "token: example", 1)
	cfg, err := LoadRouter(configFile(t, data), "home")
	if err != nil || cfg.Token != "example" || cfg.Login != "" || cfg.Password != "" {
		t.Fatalf("expected token-only configuration: %v", err)
	}
	for name, invalid := range map[string]string{
		"HTTP":     strings.Replace(data, "https:", "http:", 1),
		"blank":    strings.Replace(data, "token: example", `token: "   "`, 1),
		"login":    data + "    login: operator\n",
		"password": data + "    password: secret\n",
		"both":     sample + "    token: example\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadRouter(configFile(t, invalid), "home"); err == nil || strings.Contains(err.Error(), "example") {
				t.Fatal("expected rejection without exposing credentials")
			}
		})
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
