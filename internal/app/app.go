package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/FasdAR/netcrazeTropa/internal/backup"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

type App struct {
	Executable func() (string, error)
	Open       OpenRouter
	Progress   io.Writer
	Catalog    Catalog
	Backups    backup.Store
}

func (a *App) progress(format string, args ...any) {
	if a.Progress != nil {
		_, _ = fmt.Fprintf(a.Progress, format+"\n", args...)
	}
}

func (a *App) configPath() (string, error) {
	executable := a.Executable
	if executable == nil {
		executable = os.Executable
	}
	path, err := executable()
	if err != nil {
		return "", fmt.Errorf("locate executable for router config: %w", err)
	}
	return filepath.Join(filepath.Dir(path), "config.yaml"), nil
}

// RouterSummaries lists the configured router endpoints without connecting to them.
func (a *App) RouterSummaries() ([]settings.RouterSummary, error) {
	path, err := a.configPath()
	if err != nil {
		return nil, err
	}
	return settings.LoadRouterSummaries(path)
}

func (a *App) loadRouter(routerName string) (settings.Router, error) {
	path, err := a.configPath()
	if err != nil {
		return settings.Router{}, err
	}
	return settings.LoadRouter(path, routerName)
}

func (a *App) connect(cfg settings.Router) (Router, error) {
	a.progress("Connecting to router %s", cfg.Name)
	r, err := a.Open(cfg)
	if err != nil {
		return nil, fmt.Errorf("router %s: open connection: %w", cfg.Name, err)
	}
	return r, nil
}

func (a *App) readInfo(ctx context.Context, cfg settings.Router, r Router) (RouterInfo, error) {
	a.progress("Reading router info: %s", cfg.Name)
	info, err := r.Info(ctx)
	if err != nil {
		return RouterInfo{}, fmt.Errorf("router %s: read info: %w", cfg.Name, err)
	}
	info.InterfaceIDs = slices.Clone(info.InterfaceIDs)
	slices.Sort(info.InterfaceIDs)
	return info, nil
}

func (a *App) Info(ctx context.Context, routerName string) (RouterInfo, error) {
	cfg, err := a.loadRouter(routerName)
	if err != nil {
		return RouterInfo{}, err
	}
	r, err := a.connect(cfg)
	if err != nil {
		return RouterInfo{}, err
	}
	return a.readInfo(ctx, cfg, r)
}
