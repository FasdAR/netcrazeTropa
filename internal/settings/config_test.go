package settings

import (
	"os"
	"path/filepath"
	"reflect"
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
	want := []string{filepath.Join(filepath.Dir(path), "services.yaml")}
	if !reflect.DeepEqual(r.ServicesPaths, want) || r.InterfaceID != "Wireguard1" {
		t.Fatalf("unexpected selected router: %v %s", r.ServicesPaths, r.InterfaceID)
	}
}

func TestServicesPaths(t *testing.T) {
	absolute := filepath.ToSlash(filepath.Join(t.TempDir(), "extra.yaml"))
	data := strings.Replace(sample, "./services.yaml", `[./services.yaml, '`+strings.ReplaceAll(absolute, "'", "''")+`', sub/local.yaml]`, 1)
	path := configFile(t, data)
	r, err := LoadRouter(path, "home")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	want := []string{filepath.Join(dir, "services.yaml"), filepath.FromSlash(absolute), filepath.Join(dir, "sub", "local.yaml")}
	if !reflect.DeepEqual(r.ServicesPaths, want) {
		t.Fatalf("got services paths %v, want %v", r.ServicesPaths, want)
	}
}

func TestServicesPathsRejectInvalidValues(t *testing.T) {
	for name, data := range map[string]string{
		"missing":     strings.Replace(sample, "      services-path: ./services.yaml\n", "", 1),
		"empty":       strings.Replace(sample, "./services.yaml", "[]", 1),
		"null":        strings.Replace(sample, "./services.yaml", "null", 1),
		"blank item":  strings.Replace(sample, "./services.yaml", "['  ']", 1),
		"null item":   strings.Replace(sample, "./services.yaml", "[null]", 1),
		"number item": strings.Replace(sample, "./services.yaml", "[123]", 1),
		"mapping":     strings.Replace(sample, "./services.yaml", "{first: services.yaml}", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadRouter(configFile(t, data), "home"); err == nil {
				t.Fatal("expected invalid services-path to be rejected")
			}
		})
	}
}

func TestRouterEqual(t *testing.T) {
	a := Router{Name: "home", URL: "https://router.example", Token: "example", InterfaceID: "Wireguard1", ServicesPaths: []string{"common.yaml", "extra.yaml"}}
	b := a
	b.ServicesPaths = []string{"common.yaml", "extra.yaml"}
	if !a.Equal(b) {
		t.Fatal("equivalent configurations with separate path slices must compare equal")
	}
	b.ServicesPaths[0], b.ServicesPaths[1] = b.ServicesPaths[1], b.ServicesPaths[0]
	if a.Equal(b) {
		t.Fatal("configurations with a different file order must not compare equal")
	}
	b = a
	b.Token = "different"
	if a.Equal(b) {
		t.Fatal("configurations with different credentials must not compare equal")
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

func TestLoadServicesSourceSchema(t *testing.T) {
	data := `services:
  youtube: {types: [domain, cidr]}
  local:
    types: [domain]
    sources: [iplist, direct]
    direct: {domain: [example.org], cidr: [192.0.2.0/24]}
  empty: {types: [cidr], sources: [direct], direct: {}}
`
	got, err := LoadServices(configFile(t, data))
	if err != nil {
		t.Fatal(err)
	}
	want := []Service{
		{Name: "youtube", Kinds: []string{"domain", "cidr"}, Sources: []Source{SourceAll}},
		{Name: "local", Kinds: []string{"domain"}, Sources: []Source{SourceIPList, SourceDirect}, Direct: &DirectData{Domains: []string{"example.org"}, CIDRs: []string{"192.0.2.0/24"}}},
		{Name: "empty", Kinds: []string{"cidr"}, Sources: []Source{SourceDirect}, Direct: &DirectData{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestLoadServicesRejectsInvalidSchema(t *testing.T) {
	for name, data := range map[string]string{
		"legacy":              `youtube: [domain, cidr]`,
		"missing types":       `x: {sources: [all]}`,
		"duplicate type":      `x: {types: [domain, domain]}`,
		"unknown type":        `x: {types: [other]}`,
		"null source list":    `x: {types: [domain], sources: null}`,
		"empty source list":   `x: {types: [domain], sources: []}`,
		"duplicate source":    `x: {types: [domain], sources: [iplist, iplist]}`,
		"unknown source":      `x: {types: [domain], sources: [other]}`,
		"duplicate service":   `x: {types: [domain]}, x: {types: [cidr]}`,
		"unknown field":       `x: {types: [domain], domain: [example.org]}`,
		"duplicate field":     `x: {types: [domain], types: [cidr]}`,
		"unknown direct":      `x: {types: [domain], direct: {domains: [example.org]}}`,
		"duplicate direct":    `x: {types: [domain], direct: {domain: [], domain: []}}`,
		"non-string value":    `x: {types: [domain], direct: {domain: [42]}}`,
		"null direct block":   `x: {types: [domain], direct: null}`,
		"missing direct":      `x: {types: [domain], sources: [direct]}`,
		"direct not selected": `x: {types: [domain], sources: [iplist, v2fly], direct: {}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadServices(configFile(t, "services: {"+data+"}\n")); err == nil {
				t.Fatal("invalid service configuration accepted")
			}
		})
	}
}

func TestRejectInvalidSettings(t *testing.T) {
	if _, err := LoadRouter(configFile(t, sample+"  - name: home\n"), "home"); err == nil {
		t.Fatal("duplicate router accepted")
	}
	if _, err := LoadServices(configFile(t, "services: {youtube: {types: [ip]}}\n")); err == nil {
		t.Fatal("unknown type accepted")
	}
	if _, err := LoadServices(configFile(t, "secrets: hidden\n")); err == nil {
		t.Fatal("unknown field accepted")
	}
}
