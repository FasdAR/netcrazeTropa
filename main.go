package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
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

// Build metadata can be set via -ldflags.
var version = "dev"
var commit string

func versionLabel(version, commit string, info *debug.BuildInfo) string {
	if commit == "" && info != nil {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				commit = setting.Value
				break
			}
		}
	}
	if commit == "" {
		return version
	}
	return version + " " + commit
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, keenetic.Open, os.Executable)
	err = errors.Join(err, keenetic.Close())
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, errOut io.Writer, open app.OpenRouter, executable func() (string, error)) error {
	a := &app.App{
		Executable: executable,
		Backups:    backup.Store{Executable: executable, Now: time.Now},
		Open:       open, Progress: errOut, Catalog: userCatalog{executable: executable},
	}
	buildInfo, _ := debug.ReadBuildInfo()
	cmd := cli.NewRoot(a, out, errOut, func(out io.Writer, force bool) error {
		path, err := executable()
		if err != nil {
			return fmt.Errorf("locate executable for examples: %w", err)
		}
		return copyExample(path, out, force)
	}, versionLabel(version, commit, buildInfo))
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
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
func (u userCatalog) Lookup(services []string, kind app.Kind, source settings.Source) ([]app.LookupResult, error) {
	c, err := u.open()
	if err != nil {
		return nil, err
	}
	return c.Lookup(services, kind, source)
}
