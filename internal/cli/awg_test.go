package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

func TestUpdateAWGFlags(t *testing.T) {
	flags := []string{"--router", "--conf-file", "--interface-id"}
	for i, flag := range flags {
		for _, blank := range []bool{false, true} {
			args := []string{"updateAWG"}
			for j, f := range flags {
				if i != j {
					args = append(args, f, "value")
				} else if blank {
					args = append(args, f, " ")
				}
			}
			cmd := NewRoot(&app.App{}, io.Discard, io.Discard, nil, "dev")
			cmd.SetArgs(args)
			if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(flag, "--")) {
				t.Errorf("%v: expected flag error for %s, got %v", args, flag, err)
			}
		}
	}
	cmd := NewRoot(&app.App{}, io.Discard, io.Discard, nil, "dev")
	cmd.SetArgs([]string{"updateAWG", "--router", "b", "--conf-file", "c", "--interface-id", "d", "extra"})
	if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "extra") {
		t.Fatalf("expected positional argument error, got %v", err)
	}
}

type previewRouter struct {
	app.Router
	diff string
}

func (r previewRouter) Info(context.Context) (app.RouterInfo, error) {
	return app.RouterInfo{InterfaceIDs: []string{"Wireguard7"}}, nil
}
func (r previewRouter) DiffAWG(context.Context, string, string) (string, error) { return r.diff, nil }
func (previewRouter) PrepareAWG(context.Context, string, string) (func(context.Context) error, error) {
	panic("preview prepared a mutation")
}

func TestUpdateAWGPreviewOutput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	executable := func() (string, error) { return filepath.Join(dir, "tropa"), nil }
	if err := os.WriteFile(path, []byte("routers: [{name: home, url: 'https://router.example', login: op, password: secret}]"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, router, diff, want string
		opens                    int
	}{{"diff", "home", "--- current\n+++ new\n", "+++ new", 1}, {"empty", "home", "", "private key", 1}, {"unknown router", "other", "", "not found", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			opens := 0
			a := &app.App{Executable: executable, Open: func(settings.Router) (app.Router, error) { opens++; return previewRouter{diff: tc.diff}, nil }}
			cmd := NewRoot(a, &out, io.Discard, nil, "dev")
			cmd.SetArgs([]string{"updateAWG", "--router", tc.router, "--conf-file", "vpn.conf", "--interface-id", "Wireguard7", "--dry-run"})
			err := cmd.ExecuteContext(t.Context())
			if tc.opens == 0 {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("unexpected error: %v", err)
				}
			} else if err != nil || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("output=%q err=%v", out.String(), err)
			}
			if opens != tc.opens {
				t.Fatalf("opens=%d want %d", opens, tc.opens)
			}
		})
	}
}
