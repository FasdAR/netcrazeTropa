//go:build !windows

package backup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPOSIXPrivacy(t *testing.T) {
	dir := t.TempDir()
	s := Store{Executable: func() (string, error) { return filepath.Join(dir, "tropa"), nil }}
	path := filepath.Join(dir, "backup")
	if err := os.Symlink(t.TempDir(), path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save("home", []byte("config")); err == nil {
		t.Fatal("accepted symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f, err := s.Save("home", []byte("config"))
	if err != nil {
		t.Fatal(err)
	}
	for p, mode := range map[string]os.FileMode{path: 0700, f.Path: 0600} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm()&^mode != 0 {
			t.Fatalf("unsafe mode at %s: %v %v", p, st, err)
		}
	}
	if err := os.Chmod(f.Path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Load(); err == nil {
		t.Fatal("loaded file readable by others")
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save("other", []byte("config")); err == nil {
		t.Fatal("saved into directory readable by others")
	}
}
