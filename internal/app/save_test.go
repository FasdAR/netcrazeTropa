package app

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSaveIsFinalOperation(t *testing.T) {
	for _, op := range []string{"update", "delete"} {
		t.Run(op, func(t *testing.T) {
			a, r, _, _ := serviceSetup(t, "domain")
			var err error
			if op == "update" {
				err = a.UpdateService(t.Context(), "home")
			} else {
				err = a.DeleteInterfaceData(t.Context(), "home", Domain)
			}
			wantDownloads := 0
			if op == "update" {
				wantDownloads = 1
			}
			if err != nil || r.downloads != wantDownloads || r.verified == nil || !slices.Equal(r.calls[r.callsAtVerify:], []string{"save"}) {
				t.Fatal(err, r.calls)
			}
		})
	}
}

func TestSaveFailureReportsExistingBackup(t *testing.T) {
	a, r, _, _ := serviceSetup(t, "domain")
	r.saveErr = ErrMutationRejected
	err := a.UpdateService(t.Context(), "home")
	exe, _ := a.Backups.Executable()
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), "backup", "*.config"))
	if !errors.Is(err, r.saveErr) || len(files) != 1 || !strings.Contains(err.Error(), files[0]) || r.downloads != 1 || !slices.Equal(r.calls[r.callsAtVerify:], []string{"save"}) {
		t.Fatal(err, files, r.downloads, r.calls)
	}
	if b, e := os.ReadFile(files[0]); e != nil || string(b) != original {
		t.Fatal("backup changed", e)
	}
}
