package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/FasdAR/netcrazeTropa/internal/backup"
)

// ErrMutationRejected is a definite router rejection, not a lost HTTP reply.
var ErrMutationRejected = errors.New("router rejected configuration change")

// Compare configuration statements, not volatile export metadata. Never use
// this normalized representation for storage, upload or byte-level readback.
func configBody(data []byte) []byte {
	text := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	for bytes.HasPrefix(text, []byte("! $$")) {
		_, rest, ok := bytes.Cut(text, []byte("\n"))
		if !ok {
			return nil
		}
		text = rest
	}
	return bytes.Trim(text, "\n")
}

// The boolean permits automatic rollback only when the original live state was verified.
func (a *App) createBackup(ctx context.Context, name string, r RecoveryRouter) (backup.File, bool, error) {
	a.progress("Creating configuration backup: %s", name)
	saved, err := r.Startup(ctx)
	if err != nil {
		return backup.File{}, false, err
	}
	body := configBody(saved)
	if len(body) == 0 {
		return backup.File{}, false, errors.New("empty startup-config")
	}
	live, liveErr := r.Running(ctx)
	if err := ctx.Err(); err != nil {
		return backup.File{}, false, err
	}
	liveBody := configBody(live)
	verified := liveErr == nil && len(liveBody) > 0
	if verified && !bytes.Equal(body, liveBody) {
		return backup.File{}, false, errors.New("running-config differs from startup-config; check unsaved changes")
	}
	file, err := a.Backups.Save(name, saved)
	if err != nil {
		return backup.File{}, false, err
	}
	a.progress("Backup saved: %s", file.Path)
	if !verified {
		a.progress("Warning: running-config unavailable; unsaved changes may be persisted and are not in the backup")
		a.progress("Warning: automatic rollback disabled for this update")
	}
	return file, verified, nil
}

func (a *App) recoverUpdate(ctx context.Context, r RecoveryRouter, file backup.File, cause error) error {
	failure := fmt.Errorf("update failed (backup: %s): %w", file.Path, cause)
	if ctx.Err() != nil || (!errors.Is(cause, ErrSnapshotMismatch) && !errors.Is(cause, ErrMutationRejected)) {
		return fmt.Errorf("automatic rollback skipped (result uncertain or cancelled): %w", failure)
	}
	a.progress("Checking configuration before rollback")
	data, err := file.Load()
	if err != nil {
		return errors.Join(failure, err)
	}
	saved, err := r.Startup(ctx)
	if err != nil {
		return errors.Join(failure, fmt.Errorf("cannot check startup-config before rollback: %w", err))
	}
	live, err := r.Running(ctx)
	if err != nil {
		return errors.Join(failure, fmt.Errorf("cannot check running-config before rollback: %w", err))
	}
	if bytes.Equal(data, saved) && bytes.Equal(configBody(data), configBody(live)) {
		return fmt.Errorf("original configuration still present; no reboot needed: %w", failure)
	}
	a.progress("Restoring complete startup-config from %s", file.Path)
	if err := a.rollback(ctx, r, file); err != nil {
		return errors.Join(failure, fmt.Errorf("rollback not confirmed: %w", err))
	}
	a.progress("Rollback completed; previous configuration verified")
	return fmt.Errorf("previous configuration restored: %w", failure)
}

func (a *App) rollback(ctx context.Context, r RecoveryRouter, file backup.File) error {
	data, err := file.Load()
	if err != nil {
		return err
	}
	if err := r.UploadStartup(ctx, data); err != nil {
		return fmt.Errorf("upload backup: %w", err)
	}
	a.progress("Verifying uploaded startup-config before reboot")
	restored, err := r.Startup(ctx)
	if err != nil {
		return fmt.Errorf("read back uploaded startup-config: %w", err)
	}
	if !bytes.Equal(data, restored) {
		return errors.New("uploaded startup-config differs from backup; reboot blocked")
	}
	// Do not save here: that would overwrite the uploaded file with the failed update.
	before, err := r.Uptime(ctx)
	if err != nil {
		return fmt.Errorf("read pre-reboot uptime: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	a.progress("Rebooting router; waiting up to 180 seconds for a new boot")
	start := time.Now()
	// The connection can disappear before an acknowledgement. Never resend.
	rebootErr := r.Reboot(ctx)
	if errors.Is(rebootErr, ErrMutationRejected) {
		return fmt.Errorf("reboot rejected: %w", rebootErr)
	}
	for {
		select {
		case <-ctx.Done():
			return errors.Join(fmt.Errorf("waiting for a new boot: %w", ctx.Err()), rebootErr)
		case <-time.After(5 * time.Second):
		}
		a.progress("Waiting for router (%s)", time.Since(start).Round(time.Second))
		uptime, err := r.Uptime(ctx)
		elapsed := time.Since(start)
		// A reachable management API may still be serving the old boot.
		if err != nil || uptime > elapsed+time.Second || uptime+time.Second >= before+elapsed {
			continue
		}
		saved, err := r.Startup(ctx)
		if err != nil {
			continue
		}
		live, err := r.Running(ctx)
		if err != nil {
			continue
		}
		if !bytes.Equal(saved, data) || !bytes.Equal(configBody(live), configBody(data)) {
			return errors.New("configuration after reboot differs from backup")
		}
		return nil
	}
}
