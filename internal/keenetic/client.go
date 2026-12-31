// Package keenetic adapts gokeenapi's process-scoped RCI client to the app's router port.
package keenetic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/diagnostic"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
	kc "github.com/noksa/gokeenapi/pkg/config"
	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
	models "github.com/noksa/gokeenapi/pkg/gokeenrestapimodels"
)

var token = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

var connection struct {
	sync.Mutex
	cfg     *settings.Router
	tempDir string
	closed  bool
}

type client struct{ name, interfaceID string }

type silentLogger struct{}

func (silentLogger) Errorf(string, ...any) {}
func (silentLogger) Warnf(string, ...any)  {}
func (silentLogger) Debugf(string, ...any) {}

type tokenTransport struct {
	base  http.RoundTripper
	token string
}

func (t tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Set("X-NDMA-TKN", t.token)
	resp, err := t.base.RoundTrip(r)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	// Stop before gokeenapi's 401 hook attempts password login and replays the request.
	_ = resp.Body.Close()
	return nil, fmt.Errorf("HTTP %s: router rejected access token", resp.Status)
}

// Open binds the library to a single router for this invocation.
func Open(cfg settings.Router) (app.Router, error) {
	if cfg.Token != "" && !strings.HasPrefix(cfg.URL, "https://") {
		return nil, errors.New("router token requires HTTPS")
	}
	connection.Lock()
	defer connection.Unlock()
	if connection.closed {
		return nil, errors.New("router session is closed")
	}
	if connection.cfg != nil {
		if !connection.cfg.Equal(cfg) {
			return nil, errors.New("a different router is already configured for this process")
		}
		return &client{name: cfg.Name, interfaceID: cfg.InterfaceID}, nil
	}
	dir, err := os.MkdirTemp("", "tropa-router-")
	if err != nil {
		return nil, err
	}
	kc.Cfg = kc.GokeenapiConfig{Keenetic: kc.Keenetic{URL: strings.TrimRight(cfg.URL, "/"), Login: cfg.Login, Password: cfg.Password}, DataDir: dir}
	httpClient, err := gokeenrestapi.Common.GetApiClient()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, safeError(context.Background(), "initialize REST session", err)
	}
	if cfg.Token != "" {
		client := httpClient.GetClient()
		client.Transport = tokenTransport{base: client.Transport, token: cfg.Token}
	}
	httpClient.GetClient().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	httpClient.SetLogger(silentLogger{})
	// A dropped reply does not tell us whether the router applied a write.
	// The library's explicit retry after an authentication rejection still works.
	httpClient.SetRetryCount(0)
	httpClient.SetResponseBodyLimit(8 << 20)
	cfg.ServicesPaths = slices.Clone(cfg.ServicesPaths)
	connection.cfg = &cfg
	connection.tempDir = dir
	return &client{name: cfg.Name, interfaceID: cfg.InterfaceID}, nil
}

// Close removes the library's private temporary session cache at process exit.
func Close() error {
	connection.Lock()
	defer connection.Unlock()
	if connection.tempDir == "" {
		return nil
	}
	err := os.RemoveAll(connection.tempDir)
	connection.tempDir = ""
	connection.closed = true
	return err
}

func safeError(ctx context.Context, stage string, err error) error {
	// Library errors can include the response body or router-provided messages.
	safe := ctx.Err()
	if safe == nil {
		if errors.Is(err, context.DeadlineExceeded) {
			safe = context.DeadlineExceeded
		} else {
			safe = errors.New("router request failed (check connectivity, credentials and firmware)")
		}
	}
	return diagnostic.WithDetail(fmt.Errorf("%s: %w", stage, safe), err)
}

func get[T any](ctx context.Context, path string) (T, error) {
	var result T
	b, err := gokeenrestapi.Common.ExecuteGetSubPathContext(ctx, path)
	if err != nil {
		return result, safeError(ctx, path, err)
	}
	if err := json.Unmarshal(b, &result); err != nil || strings.TrimSpace(string(b)) == "null" {
		return result, diagnostic.WithDetail(fmt.Errorf("%s: unexpected RCI response", path), err)
	}
	return result, nil
}

func (c *client) Info(ctx context.Context) (app.RouterInfo, error) {
	v, err := get[models.Version](ctx, "/rci/show/version")
	if err != nil {
		return app.RouterInfo{}, err
	}
	ndms := v.Ndm.Exact
	if ndms == "" {
		ndms = v.Title
	}
	if ndms == "" {
		return app.RouterInfo{}, errors.New("router did not report an NDMS version")
	}
	type iface struct {
		models.RciShowInterface
		Alias string `json:"interface-name"`
	}
	rows, err := get[map[string]iface](ctx, "/rci/show/interface")
	if err != nil {
		return app.RouterInfo{}, err
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.Id == "" {
			return app.RouterInfo{}, errors.New("router returned an interface without an ID")
		}
		ids = append(ids, row.Id)
	}
	slices.Sort(ids)
	name := v.Model
	if name == "" {
		name = c.name
	}
	return app.RouterInfo{Name: name, NDMS: ndms, InterfaceIDs: slices.Compact(ids)}, nil
}

func (c *client) checkScope(iface string) error {
	if iface != c.interfaceID || !token.MatchString(iface) {
		return errors.New("operation is outside the configured VPN interface")
	}
	return nil
}

func execute(ctx context.Context, commands []string) error {
	for chunk := range slices.Chunk(commands, 100) {
		requests := make([]models.ParseRequest, len(chunk))
		for i, command := range chunk {
			requests[i] = models.ParseRequest{Parse: command}
		}
		results, err := gokeenrestapi.Common.ExecutePostParseContext(ctx, requests...)
		// gokeenapi returns the parsed statuses alongside its error for a rejected batch.
		for _, result := range results {
			for _, st := range result.Parse.Status {
				if strings.EqualFold(strings.TrimSpace(st.Status), gokeenrestapi.StatusError) {
					return diagnostic.WithDetail(app.ErrMutationRejected, err)
				}
			}
		}
		if err != nil {
			return safeError(ctx, "execute RCI command batch", err)
		}
		if len(results) != len(requests) {
			return errors.New("wrong number of RCI command results")
		}
		for _, result := range results {
			if len(result.Parse.Status) == 0 {
				return errors.New("missing RCI command status")
			}
			for _, status := range result.Parse.Status {
				// RCI can return informational statuses instead of an explicit OK.
				// gokeenapi handles explicit router errors; reject malformed statuses.
				if strings.TrimSpace(status.Status) == "" {
					return errors.New("empty RCI command status")
				}
			}
		}
	}
	return nil
}

func (*client) Save(ctx context.Context) error {
	return execute(ctx, []string{gokeenrestapi.Common.SaveConfigParseRequest().Parse})
}
