package app

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"

	"github.com/FasdAR/netcrazeTropa/internal/backup"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

type State interface {
	Load() (settings.Selection, error)
	Save(settings.Selection) error
}

type App struct {
	State    State
	Open     OpenRouter
	Progress io.Writer
	Catalog  Catalog
	Backups  backup.Store
}

func (a *App) progress(format string, args ...any) {
	if a.Progress != nil {
		_, _ = fmt.Fprintf(a.Progress, format+"\n", args...)
	}
}

func (a *App) Init(ctx context.Context, path, routerName string) (RouterInfo, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return RouterInfo{}, err
	}
	cfg, err := settings.LoadRouter(path, routerName)
	if err != nil {
		return RouterInfo{}, err
	}
	r, err := a.connect(cfg)
	if err != nil {
		return RouterInfo{}, err
	}
	info, err := a.readInfo(ctx, cfg, r)
	if err != nil {
		return RouterInfo{}, err
	}
	if err := a.State.Save(settings.Selection{ConfigPath: path, RouterName: routerName}); err != nil {
		return RouterInfo{}, fmt.Errorf("save active router: %w", err)
	}
	return info, nil
}

func (a *App) active() (settings.Router, error) {
	selection, err := a.State.Load()
	if err != nil {
		return settings.Router{}, err
	}
	return settings.LoadRouter(selection.ConfigPath, selection.RouterName)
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

func (a *App) Info(ctx context.Context) (RouterInfo, error) {
	cfg, err := a.active()
	if err != nil {
		return RouterInfo{}, err
	}
	r, err := a.connect(cfg)
	if err != nil {
		return RouterInfo{}, err
	}
	return a.readInfo(ctx, cfg, r)
}
