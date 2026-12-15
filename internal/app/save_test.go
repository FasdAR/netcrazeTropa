package app

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

func TestSaveConfirmation(t *testing.T) {
	for _, mode := range []string{"delayed", "timeout", "cancel", "save-error", "unsupported", "read-error"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, r, _, _ := serviceSetup(t, "domain")
				var log bytes.Buffer
				a.Progress = &log
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				n := 0
				if mode == "save-error" {
					r.saveErr = errors.New("write failed")
				}
				r.startup = func(ctx context.Context, want Expected) error {
					n++
					if want.Groups == nil || want.Routes != nil || r.calls[len(r.calls)-1] != "save" {
						t.Fatal("wrong scope/order")
					}
					switch mode {
					case "unsupported":
						return ErrStartupUnsupported
					case "read-error":
						return errors.New("failed")
					case "cancel":
						cancel()
					case "delayed":
						if n == 2 {
							return nil
						}
					}
					return ErrSnapshotMismatch
				}
				err := a.UpdateService(ctx)
				if (err == nil) != (mode == "delayed" || mode == "unsupported") || !slices.Equal(r.calls, []string{"delete DNS Wireguard1", "add DNS Wireguard1", "save"}) {
					t.Fatalf("err=%v calls=%v", err, r.calls)
				}
				if mode == "unsupported" && !strings.Contains(log.String(), "not verified") {
					t.Fatal(log.String())
				}
				if mode == "timeout" && !errors.Is(err, context.DeadlineExceeded) || mode == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if n != map[string]int{"delayed": 2, "timeout": 15, "cancel": 1, "save-error": 0, "unsupported": 1, "read-error": 1}[mode] {
					t.Fatalf("reads=%d", n)
				}
			})
		})
	}
}
