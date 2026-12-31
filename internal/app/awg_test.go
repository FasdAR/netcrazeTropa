package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/backup"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

type awgWorkflowRouter struct {
	infoRouter
	calls                []string
	backupErr, importErr error
}

func (r *awgWorkflowRouter) DiffAWG(_ context.Context, conf, id string) (string, error) {
	r.calls = append(r.calls, "diff "+conf+" "+id)
	return "visible diff", nil
}
func (r *awgWorkflowRouter) PrepareAWG(_ context.Context, conf, id string) (func(context.Context) error, error) {
	r.calls = append(r.calls, "prepare "+conf+" "+id)
	return func(context.Context) error { r.calls = append(r.calls, "import"); return r.importErr }, nil
}
func (r *awgWorkflowRouter) Startup(context.Context) ([]byte, error) {
	r.calls = append(r.calls, "backup")
	return []byte(original), r.backupErr
}
func (r *awgWorkflowRouter) Save(context.Context) error {
	r.calls = append(r.calls, "save")
	return nil
}

func TestUpdateAWGWorkflow(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		preview, noVPN, absent bool
		backupErr, importErr   error
		calls                  []string
	}{
		{name: "preview", preview: true, noVPN: true, calls: []string{"diff vpn.conf Wireguard7"}},
		{name: "apply", calls: []string{"prepare vpn.conf Wireguard7", "backup", "import", "save"}},
		{name: "backup fails", backupErr: errors.New("offline"), calls: []string{"prepare vpn.conf Wireguard7", "backup"}},
		{name: "import fails", importErr: errors.New("rejected"), calls: []string{"prepare vpn.conf Wireguard7", "backup", "import"}},
		{name: "interface missing", absent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			cfg := twoRouters
			if tc.noVPN {
				cfg = strings.Replace(cfg, "    vpn: {interfaceId: Wireguard1, services-path: services.yaml}\n", "", 1)
			}
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			ids := []string{"Wireguard1"}
			if !tc.absent {
				ids = append(ids, "Wireguard7")
			}
			r := &awgWorkflowRouter{infoRouter: infoRouter{info: RouterInfo{InterfaceIDs: ids}}, backupErr: tc.backupErr, importErr: tc.importErr}
			executable := func() (string, error) { return filepath.Join(dir, "tropa"), nil }
			a := &App{Executable: executable, Open: func(cfg settings.Router) (Router, error) {
				if cfg.Name != "home" || cfg.InterfaceID != "Wireguard7" {
					t.Fatalf("wrong router scope: %s/%s", cfg.Name, cfg.InterfaceID)
				}
				return r, nil
			}, Backups: backup.Store{Executable: executable}}
			diff, err := a.UpdateAWG(t.Context(), "home", "vpn.conf", "Wireguard7", tc.preview)
			if (err != nil) != (tc.backupErr != nil || tc.importErr != nil || tc.absent) || !slices.Equal(r.calls, tc.calls) {
				t.Fatalf("err=%v calls=%v want %v", err, r.calls, tc.calls)
			}
			if tc.preview && diff != "visible diff" {
				t.Fatalf("diff=%q", diff)
			}
			files, _ := filepath.Glob(filepath.Join(dir, "backup", "home_*_backup.config"))
			if !tc.preview && !tc.absent && tc.backupErr == nil {
				if len(files) != 1 {
					t.Fatalf("expected one backup, got %v", files)
				}
				if tc.importErr != nil && !strings.Contains(err.Error(), files[0]) {
					t.Fatalf("missing backup path: %v", err)
				}
			} else if len(files) != 0 {
				t.Fatalf("unexpected backup: %v", files)
			}
		})
	}
}
