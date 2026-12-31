package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

// UpdateAWG targets an explicitly selected WireGuard interface.
func (a *App) UpdateAWG(ctx context.Context, routerName, confPath, interfaceID string, dryRun bool) (string, error) {
	path, err := a.configPath()
	if err != nil {
		return "", err
	}
	cfg, err := settings.LoadAWGRouter(path, routerName, interfaceID)
	if err != nil {
		return "", err
	}
	r, err := a.verifiedRouter(ctx, cfg)
	if err != nil {
		return "", err
	}
	awg, ok := r.(AWGRouter)
	if !ok {
		return "", errors.New("router does not support AWG updates")
	}
	if dryRun {
		return awg.DiffAWG(ctx, confPath, interfaceID)
	}
	apply, err := awg.PrepareAWG(ctx, confPath, interfaceID)
	if err != nil {
		return "", err
	}
	file, err := a.createBackup(ctx, cfg.Name, r)
	if err != nil {
		return "", fmt.Errorf("router %s: backup failed; AWG update not started: %w", cfg.Name, err)
	}
	if err = ctx.Err(); err == nil {
		err = a.change(cfg, "Importing AWG configuration", func() error { return apply(ctx) })
	}
	if err == nil {
		err = a.change(cfg, "Saving configuration", func() error { return r.Save(ctx) })
	}
	if err != nil {
		return "", fmt.Errorf("AWG update failed (backup: %s): %w", file.Path, err)
	}
	return "", nil
}
