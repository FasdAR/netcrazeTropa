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
	if err = createPrivateDir(dir); err != nil && !errors.Is(err, os.ErrExist) {
		return File{}, fmt.Errorf("create backup directory: %w", err)
	}
	release, err := holdPrivateDir(dir)
	if err != nil {
		return File{}, fmt.Errorf("check backup directory: %w", err)
	}
	defer func() { _ = release() }()
	filename := fmt.Sprintf("%s_%s_backup.config", name, now().Format("2006-01-02_15-04-05"))
	file := File{Path: filepath.Join(dir, filename), digest: sha256.Sum256(data), size: int64(len(data))}
	f, err := createPrivateFile(file.Path)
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
	release, err := holdPrivateDir(filepath.Dir(f.Path))
	if err != nil {
		return nil, fmt.Errorf("check backup directory: %w", err)
	}
	defer func() { _ = release() }()
	in, err := openPrivateFile(f.Path)
	if err != nil {
		return nil, err
	}
	// Closing this read-only handle does not affect the checksum verification.
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != f.size {
		return nil, errors.New("unsafe or altered backup file")
	}
	data, err := io.ReadAll(io.LimitReader(in, f.size+1))
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(data) != f.digest {
		return nil, errors.New("backup SHA-256 mismatch")
	}
	return data, nil
}
