package main

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed examples/config.yaml examples/services.yaml
var exampleFiles embed.FS

func copyExample(executablePath string, out io.Writer, force bool) error {
	dir := filepath.Dir(executablePath)
	entries, err := exampleFiles.ReadDir("examples")
	if err != nil {
		return fmt.Errorf("list embedded examples: %w", err)
	}
	var backups map[string]string
	if force {
		backups, err = planExampleBackups(dir, entries)
		if err != nil {
			return err
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		data, err := exampleFiles.ReadFile("examples/" + name)
		if err != nil {
			return fmt.Errorf("read embedded example %s: %w", name, err)
		}
		path := filepath.Join(dir, name)
		if backup, ok := backups[name]; ok {
			if err := replaceExample(path, backup, data); err != nil {
				return fmt.Errorf("replace example %s: %w", name, err)
			}
			if _, err := fmt.Fprintf(out, "Replaced %s (backup: %s)\n", name, filepath.Base(backup)); err != nil {
				return err
			}
			continue
		}
		created, err := writeExample(path, data)
		if err != nil {
			return fmt.Errorf("copy example %s: %w", name, err)
		}
		if created {
			_, err = fmt.Fprintln(out, "Copied", name)
		} else if force {
			return fmt.Errorf("copy example %s: destination appeared after preflight: %w", name, fs.ErrExist)
		} else {
			_, err = fmt.Fprintln(out, "Skipped", name+" (already exists)")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Check every destination before making the first change in force mode.
func planExampleBackups(dir string, entries []fs.DirEntry) (map[string]string, error) {
	backups := make(map[string]string, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("check example destination: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("refuse to replace %s: not a regular file", path)
		}
		backup := filepath.Join(dir, "old."+name)
		if _, err := os.Lstat(backup); err == nil {
			return nil, fmt.Errorf("backup %s: %w", backup, fs.ErrExist)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("check example backup: %w", err)
		}
		backups[name] = backup
	}
	return backups, nil
}

func replaceExample(path, backup string, data []byte) error {
	staged, err := os.CreateTemp(filepath.Dir(path), ".tropa-example-*")
	if err != nil {
		return err
	}
	if err := installExample(staged, path, backup, data); err != nil {
		return errors.Join(err, os.Remove(staged.Name()))
	}
	return nil
}

func installExample(staged *os.File, path, backup string, data []byte) error {
	_, writeErr := staged.Write(data)
	if err := errors.Join(writeErr, staged.Close()); err != nil {
		return err
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	created, err := writeExample(backup, original)
	if err != nil {
		return fmt.Errorf("write backup: %w", err)
	}
	if !created {
		return fmt.Errorf("backup %s: %w", backup, fs.ErrExist)
	}
	return os.Rename(staged.Name(), path)
}

func writeExample(path string, data []byte) (bool, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return false, errors.Join(err, os.Remove(path))
	}
	return true, nil
}
