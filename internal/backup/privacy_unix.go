//go:build !windows

package backup

import (
	"errors"
	"os"
)

func createPrivateDir(path string) error {
	return os.Mkdir(path, 0700)
}

func holdPrivateDir(path string) (func() error, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("backup must be a private directory (0700), not a symlink")
	}
	return func() error { return nil }, nil
}

func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}

func openPrivateFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("unsafe or altered backup file")
	}
	return os.Open(path)
}
