package keenetic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/diagnostic"
	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
	models "github.com/noksa/gokeenapi/pkg/gokeenrestapimodels"
	"gopkg.in/ini.v1"
)

var _ app.AWGRouter = (*client)(nil)

func (c *client) DiffAWG(ctx context.Context, confPath, interfaceID string) (string, error) {
	if err := c.checkScope(interfaceID); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	contents, err := os.ReadFile(confPath)
	if err != nil {
		return "", fmt.Errorf("read AWG configuration: %w", err)
	}
	if err := validateAWGPreview(contents); err != nil {
		return "", err
	}
	if err := checkWireguardTarget(ctx, interfaceID); err != nil {
		return "", err
	}
	// DiffUpdate only accepts a path. Preview the exact bytes we validated,
	// not a second read of a path that may have been replaced in the meantime.
	dir, err := os.MkdirTemp("", "tropa-awg-")
	if err != nil {
		return "", fmt.Errorf("create private AWG preview directory: %w", err)
	}
	defer func() {
		// Cleanup is best-effort and must not mask a preview error.
		_ = os.RemoveAll(dir)
	}()
	snapshot := filepath.Join(dir, filepath.Base(confPath))
	if err := os.WriteFile(snapshot, contents, 0600); err != nil {
		return "", fmt.Errorf("write private AWG preview snapshot: %w", err)
	}
	diff, err := gokeenrestapi.AwgConf.DiffUpdate(snapshot, interfaceID)
	if err != nil {
		return "", safeError(ctx, "preview AWG configuration", err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return diff, nil
}

func (c *client) PrepareAWG(ctx context.Context, confPath, interfaceID string) (func(context.Context) error, error) {
	if err := c.checkScope(interfaceID); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkWireguardTarget(ctx, interfaceID); err != nil {
		return nil, err
	}
	request, err := gokeenrestapi.AwgConf.PlanUpdate(confPath, interfaceID)
	if err != nil {
		return nil, safeError(ctx, "prepare AWG configuration", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		api, err := gokeenrestapi.Common.GetApiClient()
		if err != nil {
			return safeError(ctx, "open AWG import session", err)
		}
		response, err := api.R().SetContext(ctx).SetBody(request).Post("/rci/")
		if err != nil {
			return safeError(ctx, "import AWG configuration", err)
		}
		if response == nil || response.RawResponse == nil {
			return errors.New("missing HTTP response for AWG import")
		}
		if !response.IsSuccess() {
			return fmt.Errorf("AWG import returned HTTP %d", response.StatusCode())
		}
		return checkAWGImport(response.Body(), interfaceID)
	}, nil
}

func checkWireguardTarget(ctx context.Context, interfaceID string) error {
	interfaces, err := get[map[string]models.RciShowInterface](ctx, "/rci/show/interface")
	if err != nil {
		return err
	}
	for _, iface := range interfaces {
		if iface.Id == interfaceID && strings.EqualFold(iface.Type, "Wireguard") {
			return nil
		}
	}
	return fmt.Errorf("interface %q is not an existing WireGuard interface", interfaceID)
}

func validateAWGPreview(contents []byte) error {
	cfg, err := ini.LoadSources(ini.LoadOptions{AllowNonUniqueSections: true}, contents)
	if err != nil {
		return diagnostic.WithDetail(errors.New("invalid AWG configuration"), err)
	}
	peers, _ := cfg.SectionsByName("Peer")
	if len(peers) > 1 {
		return errors.New("AWG preview does not support more than one [Peer] section")
	}
	for _, section := range cfg.Sections() {
		for _, key := range section.Keys() {
			// GoKeenAPI uses INI String(), which expands references to other
			// values, including private keys, into otherwise visible fields.
			if strings.Contains(key.Value(), "%(") {
				return errors.New("AWG preview does not support INI variable references")
			}
		}
	}
	return nil
}

func checkAWGImport(body []byte, interfaceID string) error {
	var response models.WireguardImportResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return diagnostic.WithDetail(errors.New("unexpected AWG import response"), err)
	}
	statuses := response.Interface[interfaceID].Wireguard.Import.Status
	if len(statuses) == 0 {
		return errors.New("missing AWG import status for the selected interface")
	}
	for _, status := range statuses {
		if strings.EqualFold(strings.TrimSpace(status.Status), gokeenrestapi.StatusError) {
			return diagnostic.WithDetail(app.ErrMutationRejected, fmt.Errorf("%s: %s", status.Code, status.Message))
		}
	}
	for _, status := range statuses {
		// Keenetic reports a successful WireGuard import with a message, not an OK flag.
		if !strings.EqualFold(strings.TrimSpace(status.Status), "message") {
			return diagnostic.WithDetail(errors.New("unexpected AWG import status"), fmt.Errorf("status %q", status.Status))
		}
	}
	return nil
}
