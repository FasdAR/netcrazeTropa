package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

func TestRouterFlagRequired(t *testing.T) {
	for _, args := range [][]string{
		{"info"}, {"backup"}, {"updateService"}, {"deleteInterfaceData", "--domains"},
		{"updateAWG", "--conf-file", "vpn.conf", "--interface-id", "Wireguard1", "--dry-run"},
	} {
		t.Run(args[0], func(t *testing.T) {
			for _, tc := range []struct {
				extra []string
				want  string
			}{
				{nil, `required flag(s) "router" not set`},
				{[]string{"--router="}, "--router must not be blank"},
				{[]string{"--router", " \t"}, "--router must not be blank"},
			} {
				a := &app.App{
					Executable: func() (string, error) {
						t.Fatal("looked up config without a router name")
						return "", nil
					},
					Open: func(settings.Router) (app.Router, error) {
						t.Fatal("opened router without a name")
						return nil, nil
					},
				}
				cmd := NewRoot(a, io.Discard, io.Discard, nil, "dev")
				cmd.SetArgs(append(args, tc.extra...))
				if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("extra args %q: got %v, want %q", tc.extra, err, tc.want)
				}
			}
		})
	}
}

func TestLegacyRouterArgumentsRemoved(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"init"}, `unknown command "init"`},
		{[]string{"updateAWG", "--config", "config.yaml"}, "unknown flag: --config"},
	} {
		cmd := NewRoot(&app.App{}, io.Discard, io.Discard, nil, "dev")
		cmd.SetArgs(tc.args)
		if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("args %q: got %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestCopyExampleCommand(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		force   bool
		wantErr bool
	}{
		{name: "copy", args: []string{"copyExample"}},
		{name: "force", args: []string{"copyExample", "--force"}, force: true},
		{name: "reject positional", args: []string{"copyExample", "--force", "elsewhere"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			cmd := NewRoot(&app.App{}, &out, io.Discard, func(out io.Writer, force bool) error {
				if tc.wantErr || force != tc.force {
					t.Fatalf("unexpected copy invocation with force=%v", force)
				}
				_, err := io.WriteString(out, "Copied config.yaml\n")
				return err
			}, "dev")
			cmd.SetArgs(tc.args)
			err := cmd.ExecuteContext(t.Context())
			if tc.wantErr {
				if err == nil || out.Len() != 0 {
					t.Fatalf("expected rejection without copying, got err=%v, output=%q", err, out.String())
				}
				return
			}
			if err != nil || !strings.Contains(out.String(), "Copied config.yaml") {
				t.Fatalf("copy did not run: err=%v, output=%q", err, out.String())
			}
		})
	}
}

type deleteRouter struct{ app.Router }

func (deleteRouter) Info(context.Context) (app.RouterInfo, error) {
	return app.RouterInfo{InterfaceIDs: []string{"Wireguard1"}}, nil
}
func (deleteRouter) DNSBindings(context.Context) ([]app.DNSBinding, error)        { return nil, nil }
func (deleteRouter) StaticRoutes(context.Context, string) ([]netip.Prefix, error) { return nil, nil }

func routerExecutable(t *testing.T, dir string) func() (string, error) {
	t.Helper()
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
	return func() (string, error) { return filepath.Join(dir, "tropa"), nil }
}

type backupRouter struct {
	app.Router
	downloads int
	err       error
}

func (r *backupRouter) Startup(context.Context) ([]byte, error) {
	r.downloads++
	return []byte("private-config\r\n"), r.err
}

func TestBackupCommand(t *testing.T) {
	for _, tc := range []struct {
		name             string
		args             []string
		downloadErr      error
		unsupported      bool
		wantErr          string
		opens, downloads int
	}{
		{name: "without catalog", opens: 1, downloads: 1},
		{name: "download failure", downloadErr: errors.New("offline"), wantErr: "offline", opens: 1, downloads: 1},
		{name: "unsupported", unsupported: true, wantErr: "does not support", opens: 1},
		{name: "extra argument", args: []string{"extra"}, wantErr: "extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var out bytes.Buffer
			r := &backupRouter{err: tc.downloadErr}
			opens := 0
			a := &app.App{Executable: routerExecutable(t, dir), Progress: &out, Open: func(settings.Router) (app.Router, error) {
				opens++
				if tc.unsupported {
					return deleteRouter{}, nil
				}
				return r, nil
			}}
			a.Backups.Executable = a.Executable
			cmd := NewRoot(a, &out, &out, nil, "dev")
			cmd.SetArgs(append([]string{"backup", "--router", "home"}, tc.args...))
			err := cmd.Execute()
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("got %v, want error %q", err, tc.wantErr)
			}
			if opens != tc.opens || r.downloads != tc.downloads || strings.Contains(out.String(), "private-config") {
				t.Fatalf("opens=%d downloads=%d output=%q", opens, r.downloads, out.String())
			}
			files, globErr := filepath.Glob(filepath.Join(dir, "backup", "*"))
			if globErr != nil {
				t.Fatal(globErr)
			}
			if err != nil {
				if len(files) != 0 || strings.Contains(out.String(), "Backup saved") {
					t.Fatal("reported or wrote backup on failure")
				}
				return
			}
			if len(files) != 1 || !strings.Contains(out.String(), files[0]) {
				t.Fatalf("files=%v output=%q", files, out.String())
			}
			data, err := os.ReadFile(files[0])
			if err != nil || string(data) != "private-config\r\n" {
				t.Fatalf("incorrect backup: %v", err)
			}
		})
	}
}

func TestDeleteFlags(t *testing.T) {
	executable := routerExecutable(t, t.TempDir())
	for _, tc := range []struct {
		name  string
		args  []string
		valid bool
	}{
		{name: "neither"}, {name: "both", args: []string{"--domains", "--cidr"}},
		{name: "domains", args: []string{"--domains"}, valid: true}, {name: "cidr", args: []string{"--cidr"}, valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opens := 0
			a := &app.App{Executable: executable, Open: func(settings.Router) (app.Router, error) { opens++; return deleteRouter{}, nil }}
			root := NewRoot(a, io.Discard, io.Discard, nil, "dev")
			root.SetArgs(append([]string{"deleteInterfaceData", "--router", "home"}, tc.args...))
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
