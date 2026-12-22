package keenetic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/diagnostic"
	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
	models "github.com/noksa/gokeenapi/pkg/gokeenrestapimodels"
)

var _ app.AWGRouter = (*client)(nil)

func (c *client) DiffAWG(ctx context.Context, confPath, interfaceID string) (string, error) {
	if err := c.checkScope(interfaceID); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	diff, err := gokeenrestapi.AwgConf.DiffUpdate(confPath, interfaceID)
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
		body, err := gokeenrestapi.Common.ExecutePostSubPathContext(ctx, "/rci/", request)
		if err != nil {
			return safeError(ctx, "import AWG configuration", err)
		}
		return checkAWGImport(body, interfaceID)
	}, nil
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
