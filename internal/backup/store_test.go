package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s := Store{Executable: func() (string, error) { return filepath.Join(dir, "tropa"), nil }, Now: func() time.Time { return time.Date(2026, 12, 15, 18, 30, 0, 0, time.Local) }}
	data := []byte("config\r\nend\r\n")
	for _, name := range []string{"../other", "", "a/b", `a\b`} {
		if _, err := s.Save(name, data); err == nil {
			t.Fatal(name)
		}
	}
	path := filepath.Join(dir, "backup")
	if err := os.Symlink(t.TempDir(), path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save("home", data); err == nil {
		t.Fatal("accepted symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f, err := s.Save("home", data)
	if err != nil {
		t.Fatal(err)
	}
	if f.Path != filepath.Join(path, "home_2026-12-15_18-30-00_backup.config") {
		t.Fatal(f.Path)
	}
	for p, mode := range map[string]os.FileMode{path: 0700, f.Path: 0600} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != mode {
			t.Fatalf("mode %v %v", st, err)
		}
	}
	if _, err = s.Save("home", []byte("other")); err == nil {
		t.Fatal("collision")
	}
	if got, err := f.Load(); err != nil || string(got) != string(data) {
		t.Fatal("roundtrip", err)
	}
	if err := os.WriteFile(f.Path, []byte("broken\r\nend\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Load(); err == nil {
		t.Fatal("tampering")
	}
	if err := os.Remove(f.Path); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Load(); err == nil {
		t.Fatal("missing file")
	}
}
