// Package backup keeps private, byte-exact snapshots beside the executable.
package backup

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Store struct {
	Executable func() (string, error)
	Now        func() time.Time
}

type File struct {
	Path   string
	digest [sha256.Size]byte
	size   int64
}

func privateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("backup must be a private directory (0700), not a symlink")
	}
	return nil
}

func (s Store) Save(name string, data []byte) (File, error) {
	if len(data) == 0 || strings.TrimSpace(name) == "" || strings.ContainsAny(name, "/\\:\r\n\x00") || name == "." || name == ".." {
		return File{}, errors.New("invalid backup name or empty configuration")
	}
	executable := s.Executable
	if executable == nil {
		executable = os.Executable
	}
	exe, err := executable()
	if err != nil {
		return File{}, err
	}
	now := s.Now
	if now == nil {
		now = time.Now
	}
	dir := filepath.Join(filepath.Dir(exe), "backup")
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return File{}, err
	}
	if err = privateDir(dir); err != nil {
		return File{}, err
	}
	filename := fmt.Sprintf("%s_%s_backup.config", name, now().Format("2006-01-02_15-04-05"))
	file := File{Path: filepath.Join(dir, filename), digest: sha256.Sum256(data), size: int64(len(data))}
	f, err := os.OpenFile(file.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return File{}, err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(file.Path)
		return File{}, err
	}
	if _, err = file.Load(); err != nil {
		return File{}, err
	}
	return file, nil
}

func (f File) Load() ([]byte, error) {
	if err := privateDir(filepath.Dir(f.Path)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(f.Path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != f.size {
		return nil, errors.New("unsafe or altered backup file")
	}
	in, err := os.Open(f.Path)
	if err != nil {
		return nil, err
	}
	// Closing this read-only handle does not affect the checksum verification.
	defer func() { _ = in.Close() }()
	data, err := io.ReadAll(io.LimitReader(in, f.size+1))
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(data) != f.digest {
		return nil, errors.New("backup SHA-256 mismatch")
	}
	return data, nil
}
