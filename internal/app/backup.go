package app

import (
	"context"
	"errors"

	"github.com/FasdAR/netcrazeTropa/internal/backup"
)

// Backup downloads the active router's saved configuration without changing it.
func (a *App) Backup(ctx context.Context) error {
	cfg, err := a.active()
	if err != nil {
		return err
	}
	r, err := a.connect(cfg)
	if err != nil {
		return err
	}
	_, err = a.createBackup(ctx, cfg.Name, r)
	return err
}

func (a *App) createBackup(ctx context.Context, name string, router Router) (backup.File, error) {
	r, ok := router.(BackupRouter)
	if !ok {
		return backup.File{}, errors.New("router does not support full configuration backups")
	}
	a.progress("Creating configuration backup: %s", name)
	saved, err := r.Startup(ctx)
	if err != nil {
		return backup.File{}, err
	}
	if len(saved) == 0 {
		return backup.File{}, errors.New("empty startup-config")
	}
	if err := ctx.Err(); err != nil {
		return backup.File{}, err
	}
	file, err := a.Backups.Save(name, saved)
	if err != nil {
		return backup.File{}, err
	}
	a.progress("Backup saved: %s", file.Path)
	return file, nil
}
