package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCopyExample(t *testing.T) {
	templates, err := filepath.Abs("examples")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	dir := t.TempDir()
	if err := copyExample(filepath.Join(dir, "tropa"), io.Discard, false); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries beside the executable, want 2", len(entries))
	}
	for _, name := range []string{"config.yaml", "services.yaml"} {
		want, err := os.ReadFile(filepath.Join(templates, name))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: copied content differs from template", name)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&^0600 != 0 {
				t.Errorf("%s: permissions %o allow access beyond the owner", name, info.Mode().Perm())
			}
		}
		if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: expected no file in the working directory, got %v", name, err)
		}
	}
}

func TestCopyExamplePreservesExistingPaths(t *testing.T) {
	for _, kind := range []string{"file", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			config := filepath.Join(dir, "config.yaml")
			const original = "user settings\n"
			if kind == "directory" {
				if err := os.Mkdir(config, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(config, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := copyExample(filepath.Join(dir, "tropa"), &out, false); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "Skipped config.yaml") {
				t.Errorf("missing skip notice: %q", out.String())
			}
			if kind == "directory" {
				if info, err := os.Stat(config); err != nil || !info.IsDir() {
					t.Errorf("existing directory was not preserved: %v", err)
				}
			} else if got, err := os.ReadFile(config); err != nil || string(got) != original {
				t.Errorf("existing config was not preserved: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "services.yaml")); err != nil {
				t.Errorf("missing services.yaml: %v", err)
			}
		})
	}
}

func TestCopyExampleInvalidDestination(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := copyExample(filepath.Join(file, "tropa"), io.Discard, false); err == nil {
		t.Fatal("expected an error for an invalid destination")
	}
}

func TestCopyExampleForceBacksUpAndReplaces(t *testing.T) {
	for _, both := range []bool{false, true} {
		name := "one existing file"
		if both {
			name = "both files exist"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			putExampleFixture(t, dir, "config.yaml", "current config\n")
			servicesBackup := "previous services\n"
			if both {
				servicesBackup = "current services\n"
				putExampleFixture(t, dir, "services.yaml", servicesBackup)
			} else {
				putExampleFixture(t, dir, "old.services.yaml", servicesBackup)
			}
			exe := filepath.Join(dir, "tropa")
			if err := copyExample(exe, io.Discard, true); err != nil {
				t.Fatal(err)
			}
			checkExampleFixture(t, dir, "old.config.yaml", []byte("current config\n"))
			checkExampleFixture(t, dir, "old.services.yaml", []byte(servicesBackup))
			for _, name := range []string{"config.yaml", "services.yaml"} {
				want, err := os.ReadFile(filepath.Join("examples", name))
				if err != nil {
					t.Fatal(err)
				}
				checkExampleFixture(t, dir, name, want)
			}
			putExampleFixture(t, dir, "config.yaml", "edited after replacement\n")
			if err := copyExample(exe, io.Discard, true); err == nil {
				t.Fatal("expected repeat run to fail because backups exist")
			}
			checkExampleFixture(t, dir, "config.yaml", []byte("edited after replacement\n"))
			checkExampleFixture(t, dir, "old.config.yaml", []byte("current config\n"))
			checkExampleFixture(t, dir, "old.services.yaml", []byte(servicesBackup))
		})
	}
}

func TestCopyExampleForceChecksBothFilesBeforeWriting(t *testing.T) {
	for _, kind := range []string{"backup file", "backup directory", "backup symlink", "target directory", "target symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			putExampleFixture(t, dir, "config.yaml", "current config\n")
			blocked := "services.yaml"
			if strings.HasPrefix(kind, "backup ") {
				putExampleFixture(t, dir, "services.yaml", "current services\n")
				blocked = "old.services.yaml"
			}
			path := filepath.Join(dir, blocked)
			switch {
			case strings.HasSuffix(kind, "directory"):
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(kind, "symlink"):
				if err := os.Symlink("missing.yaml", path); err != nil {
					if runtime.GOOS == "windows" {
						t.Skipf("cannot create symlink: %v", err)
					}
					t.Fatal(err)
				}
			default:
				putExampleFixture(t, dir, blocked, "keep this backup\n")
			}
			var out bytes.Buffer
			err := copyExample(filepath.Join(dir, "tropa"), &out, true)
			if err == nil || !strings.Contains(err.Error(), blocked) || out.Len() != 0 {
				t.Fatalf("expected error for %s before copying, got err=%v, output=%q", blocked, err, out.String())
			}
			checkExampleFixture(t, dir, "config.yaml", []byte("current config\n"))
			if _, err := os.Lstat(filepath.Join(dir, "old.config.yaml")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("unexpected backup of config.yaml: %v", err)
			}
			if strings.HasPrefix(kind, "backup ") {
				checkExampleFixture(t, dir, "services.yaml", []byte("current services\n"))
			}
			if kind == "backup file" {
				checkExampleFixture(t, dir, blocked, []byte("keep this backup\n"))
			}
		})
	}
}

func putExampleFixture(t *testing.T, dir, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkExampleFixture(t *testing.T, dir, name string, want []byte) {
	t.Helper()
	path := filepath.Join(dir, name)
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s: unexpected contents or read error: %v", name, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&^0600 != 0 {
			t.Errorf("%s: permissions %o allow access beyond the owner", name, info.Mode().Perm())
		}
	}
}
