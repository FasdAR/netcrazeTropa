package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const original = "! $$$ Agent: test\r\n! $$$ Model: Giga\r\ninterface Wireguard1\r\nend\r\n"
const changed = "! $$$ Agent: test\r\n! $$$ Model: Giga\r\ninterface Wireguard1\r\n    ip mtu 1200\r\nend\r\n"

type recoveryFixture struct {
	mode                                string
	cancelLive                          context.CancelFunc
	downloads, uploads, reboots, probes int
}

func (r *serviceRouter) Startup(context.Context) ([]byte, error) {
	r.downloads++
	if r.mode == "offline" && r.downloads > 1 {
		return nil, errors.New("offline")
	}
	if r.mode == "readback" && r.uploads > 0 || r.mode == "after" && r.reboots > 0 {
		return []byte(changed), nil
	}
	return []byte(original), nil
}
func (r *serviceRouter) Running(context.Context) ([]byte, error) {
	if r.cancelLive != nil {
		r.cancelLive()
		return nil, errors.New("read interrupted")
	}
	if r.mode == "unavailable" && len(r.calls) == 0 {
		return nil, errors.New("private router message")
	}
	if r.mode == "unsaved" || len(r.calls) > 0 && r.reboots == 0 && r.mode != "unchanged" {
		return []byte(changed), nil
	}
	return []byte(strings.ReplaceAll(strings.Replace(original, "Agent: test", "Agent: running", 1), "\r\n", "\n")), nil
}
func (r *serviceRouter) UploadStartup(_ context.Context, b []byte) error {
	r.uploads++
	if string(b) != original || r.mode == "upload" {
		return errors.New("bad upload")
	}
	return nil
}
func (r *serviceRouter) Reboot(context.Context) error {
	r.reboots++
	if r.mode == "lost" {
		return errors.New("lost reboot reply")
	}
	return nil
}
func (r *serviceRouter) Uptime(context.Context) (time.Duration, error) {
	r.probes++
	if r.reboots == 0 || r.mode == "old" {
		return time.Hour, nil
	}
	if r.probes == 2 {
		return 0, errors.New("offline")
	}
	return 3 * time.Second, nil
}

func TestBackupGateUnavailable(t *testing.T) {
	a, r, _, _ := serviceSetup(t, "domain, cidr")
	r.mode = "unavailable"
	var log bytes.Buffer
	a.Progress = &log
	checked := false
	r.startup = func(context.Context, Expected) error { checked = true; return nil }
	if err := a.UpdateService(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !checked || r.verified == nil || !strings.Contains(log.String(), "unsaved") || !strings.Contains(log.String(), "automatic rollback disabled") || strings.Contains(log.String(), "private") {
		t.Fatal(log.String(), r.calls)
	}
	exe, _ := a.Backups.Executable()
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), "backup", "*.config"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	if b, err := os.ReadFile(files[0]); err != nil || string(b) != original {
		t.Fatal("wrong backup", err)
	}
}

func TestBackupGateCancelled(t *testing.T) {
	a, r, _, _ := serviceSetup(t, "domain")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r.cancelLive = cancel
	if err := a.UpdateService(ctx); !errors.Is(err, context.Canceled) || len(r.calls) != 0 {
		t.Fatal(err, r.calls)
	}
}

func TestBackupGate(t *testing.T) {
	for _, mode := range []string{"ok", "unsaved", "storage", "empty"} {
		t.Run(mode, func(t *testing.T) {
			a, r, c, _ := serviceSetup(t, "domain")
			r.mode = mode
			exe, _ := a.Backups.Executable()
			dir := filepath.Join(filepath.Dir(exe), "backup")
			if mode == "storage" {
				a.Backups.Executable = func() (string, error) { return "", errors.New("read-only") }
			}
			if mode == "empty" {
				c.records = nil
			}
			err := a.UpdateService(t.Context())
			if (err == nil) != (mode == "ok" || mode == "empty") || (len(r.calls) > 0) != (mode == "ok") || r.reboots+r.uploads != 0 {
				t.Fatal(mode, err, r.calls)
			}
			files, _ := filepath.Glob(filepath.Join(dir, "home_*_backup.config"))
			if mode == "ok" {
				if len(files) != 1 {
					t.Fatal(files)
				}
				b, err := os.ReadFile(files[0])
				if err != nil || string(b) != original {
					t.Fatal("wrong backup")
				}
			} else if len(files) != 0 {
				t.Fatal(files)
			}
			if mode == "empty" && r.downloads != 0 {
				t.Fatal("unexpected export")
			}
		})
	}
}

func TestRollback(t *testing.T) {
	for _, mode := range []string{"unavailable", "mismatch", "partial", "unchanged", "stale", "read-error", "unsupported", "offline", "tamper", "upload", "readback", "lost", "old", "after"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, r, _, _ := serviceSetup(t, "domain")
				r.mode = mode
				var log bytes.Buffer
				a.Progress = &log
				cause := ErrSnapshotMismatch
				switch mode {
				case "unavailable", "partial", "unchanged":
					cause = ErrMutationRejected
					r.saveErr = cause
				case "stale":
					r.startup = func(context.Context, Expected) error { return ErrSnapshotMismatch }
				case "read-error":
					cause = errors.New("read failed")
					r.verifyErr = cause
				case "unsupported":
					r.startup = func(context.Context, Expected) error { return ErrStartupUnsupported }
				case "tamper":
					r.startup = func(context.Context, Expected) error {
						exe, _ := a.Backups.Executable()
						paths, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), "backup", "*.config"))
						if len(paths) != 1 {
							t.Fatal(paths)
						}
						if err := os.WriteFile(paths[0], []byte("tamper"), 0600); err != nil {
							t.Fatal(err)
						}
						return ErrSnapshotMismatch
					}
				default:
					r.verifyErr = cause
				}
				start := time.Now()
				err := a.UpdateService(t.Context())
				if mode == "unsupported" {
					if err != nil || r.uploads+r.reboots != 0 {
						t.Fatal(err)
					}
					return
				}
				if !errors.Is(err, cause) || !strings.Contains(err.Error(), "_backup.config") {
					t.Fatal(err)
				}
				uploads, reboots := 1, 1
				switch mode {
				case "unavailable", "read-error", "tamper", "offline", "unchanged":
					uploads, reboots = 0, 0
				case "upload", "readback":
					reboots = 0
				}
				if r.uploads != uploads || r.reboots != reboots {
					t.Fatalf("uploads=%d reboots=%d err=%v", r.uploads, r.reboots, err)
				}
				ok := mode == "mismatch" || mode == "partial" || mode == "stale" || mode == "lost"
				if strings.Contains(log.String(), "Rollback completed") != ok {
					t.Fatal(err, log.String())
				}
				if mode == "old" && time.Since(start) != 180*time.Second {
					t.Fatal(time.Since(start))
				}
				if ok && r.probes != 3 {
					t.Fatal("new boot not verified")
				}
			})
		})
	}
}
