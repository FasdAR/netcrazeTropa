package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const original = "! $$$ Agent: test\r\n! $$$ Model: Giga\r\ninterface Wireguard1\r\nend\r\n"

func (r *serviceRouter) Startup(context.Context) ([]byte, error) {
	r.downloads++
	if len(r.calls) != 0 {
		return nil, errors.New("unexpected read after mutation")
	}
	return []byte(original), r.downloadErr
}

func TestBackupGate(t *testing.T) {
	for _, mode := range []string{"ok", "download", "storage", "empty"} {
		t.Run(mode, func(t *testing.T) {
			a, r, c, _ := serviceSetup(t, "domain")
			exe, _ := a.Backups.Executable()
			switch mode {
			case "download":
				r.downloadErr = errors.New("download failed")
			case "storage":
				a.Backups.Executable = func() (string, error) { return "", errors.New("read-only") }
			case "empty":
				c.records = nil
			}
			err := a.UpdateService(t.Context(), "home")
			if (err == nil) != (mode == "ok" || mode == "empty") || (len(r.calls) > 0) != (mode == "ok") {
				t.Fatal(mode, err, r.calls)
			}
			wantDownloads := 1
			if mode == "empty" {
				wantDownloads = 0
			}
			if r.downloads != wantDownloads {
				t.Fatal("unexpected export count", r.downloads)
			}
			files, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), "backup", "home_*_backup.config"))
			if mode == "ok" {
				if len(files) != 1 {
					t.Fatal(files)
				}
				if b, e := os.ReadFile(files[0]); e != nil || string(b) != original {
					t.Fatal("wrong backup", e)
				}
			} else if len(files) != 0 {
				t.Fatal(files)
			}
		})
	}
}
