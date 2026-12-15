package app

import (
	"context"
	"errors"

	"github.com/FasdAR/netcrazeTropa/internal/backup"
)

func (a *App) createBackup(ctx context.Context, name string, r BackupRouter) (backup.File, error) {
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
