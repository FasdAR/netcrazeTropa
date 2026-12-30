package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/backup"
	"github.com/FasdAR/netcrazeTropa/internal/catalog"
	"github.com/FasdAR/netcrazeTropa/internal/cli"
	"github.com/FasdAR/netcrazeTropa/internal/diagnostic"
	"github.com/FasdAR/netcrazeTropa/internal/keenetic"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, keenetic.Open)
	err = errors.Join(err, keenetic.Close())
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, errOut io.Writer, open app.OpenRouter) error {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return fmt.Errorf("locate user config: %w", err)
	}
	a := &app.App{
		Backups: backup.Store{Executable: os.Executable, Now: time.Now},
		State:   settings.StateFile{Path: filepath.Join(cfgDir, "tropa", "selection.json")},
		Open:    open, Progress: errOut, Catalog: userCatalog{executable: os.Executable},
	}
	cmd := cli.NewRoot(a, out, errOut, func(out io.Writer, force bool) error {
		path, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate executable for examples: %w", err)
		}
		return copyExample(path, out, force)
	})
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(ctx)
	if detail, _ := cmd.PersistentFlags().GetBool(cli.DetailErrorFlag); err != nil && detail {
		_, _ = fmt.Fprintln(errOut, "WARNING: Detailed errors may contain sensitive information.")
		return diagnostic.Reveal(err)
	}
	return err
}

// Catalog commands share snapshots in the cedra directory beside the binary.
type userCatalog struct {
	executable func() (string, error)
}

func (u userCatalog) open() (app.Catalog, error) {
	path, err := u.executable()
	if err != nil {
		return nil, fmt.Errorf("locate executable for Cedra snapshots: %w", err)
	}
	return catalog.Open(filepath.Join(filepath.Dir(path), "cedra"))
}
func (u userCatalog) Sync(ctx context.Context) error {
	c, err := u.open()
	if err != nil {
		return err
	}
	return c.Sync(ctx)
}
func (u userCatalog) Lookup(services []string, kind app.Kind) ([]app.LookupResult, error) {
	c, err := u.open()
	if err != nil {
		return nil, err
	}
	return c.Lookup(services, kind)
}
