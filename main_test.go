package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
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

func TestConfigRouters(t *testing.T) {
	const routers = `routers:
  - name: z-home
    url: https://router.example.com
    token: example-token
  - name: a-office
    url: http://192.0.2.1
    login: example-login
    password: example-secret
`
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		name, config, wantOut, wantErr string
		args                           []string
	}{
		{name: "in config order", config: routers, wantOut: "z-home - https://router.example.com - token\na-office - http://192.0.2.1 - account\n"},
		{name: "empty list", config: "routers: []\n"},
		{name: "invalid URL", config: strings.Replace(routers, "http://192.0.2.1", "http://login:example-secret@192.0.2.1", 1), wantErr: "without embedded credentials"},
		{name: "missing config", wantErr: "config.yaml"},
		{name: "unexpected argument", config: routers, args: []string{"extra"}, wantErr: "unknown command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.config != "" {
				if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(tc.config), 0600); err != nil {
					t.Fatal(err)
				}
			}
			open := func(settings.Router) (app.Router, error) {
				t.Fatal("config routers opened a router")
				return nil, nil
			}
			executable := func() (string, error) { return filepath.Join(dir, "tropa"), nil }
			var out bytes.Buffer
			err := run(t.Context(), append([]string{"config", "routers"}, tc.args...), &out, io.Discard, open, executable)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), "example-secret") {
				t.Fatalf("got error %v, want %q without credentials", err, tc.wantErr)
			}
			if got := out.String(); got != tc.wantOut {
				t.Fatalf("stdout = %q, want %q", got, tc.wantOut)
			}
		})
	}
}

func TestVersionLabel(t *testing.T) {
	const revision = "0123456789abcdef0123456789abcdef01234567"
	const linkedCommit = "fedcba9876543210fedcba9876543210fedcba98"
	info := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: revision}}}
	for _, tc := range []struct {
		name, version, commit string
		info                  *debug.BuildInfo
		want                  string
	}{
		{name: "no metadata", version: "dev", want: "dev"},
		{name: "Go revision", version: "dev", info: info, want: "dev " + revision},
		{name: "tagged dev build", version: "dev-v1.2.3", commit: linkedCommit, info: info, want: "dev-v1.2.3 " + linkedCommit},
		{name: "release", version: "v1.2.3", commit: linkedCommit, info: info, want: "v1.2.3 " + linkedCommit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := versionLabel(tc.version, tc.commit, tc.info); got != tc.want {
				t.Fatalf("versionLabel = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVersionCommand(t *testing.T) {
	open := func(settings.Router) (app.Router, error) {
		t.Fatal("version opened a router")
		return nil, nil
	}
	executable := func() (string, error) {
		t.Fatal("version looked up the executable path")
		return "", nil
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &out, io.Discard, open, executable); err != nil || out.String() != "dev\n" {
		t.Fatalf("version: stdout = %q, err = %v; want dev", out.String(), err)
	}
	out.Reset()
	if err := run(t.Context(), []string{"version", "extra"}, &out, io.Discard, open, executable); err == nil || out.Len() != 0 {
		t.Fatalf("version extra: stdout = %q, err = %v; want only an error", out.String(), err)
	}
}

func TestHelpWithoutExecutable(t *testing.T) {
	var out bytes.Buffer
	executable := func() (string, error) { return "", errors.New("executable unavailable") }
	if err := run(t.Context(), []string{"help"}, &out, io.Discard, nil, executable); err != nil || !strings.Contains(out.String(), "Available Commands:") {
		t.Fatalf("help failed: %v; output: %s", err, &out)
	}
}
