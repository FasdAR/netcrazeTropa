package keenetic

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
)

func (c *client) Startup(ctx context.Context) ([]byte, error) {
	return downloadConfig(ctx, "/ci/startup-config.txt")
}
func (c *client) Running(ctx context.Context) ([]byte, error) {
	return downloadConfig(ctx, "/ci/running-config.txt")
}

// Unlike the CLI message array, /ci/ preserves headers, indentation and CRLF.
func downloadConfig(ctx context.Context, path string) ([]byte, error) {
	api, err := gokeenrestapi.Common.GetApiClient()
	if err != nil {
		return nil, safeError(ctx, path, err)
	}
	resp, err := api.R().SetContext(ctx).Get(path)
	if err != nil || resp.StatusCode() != 200 {
		return nil, safeError(ctx, path, err)
	}
	data := resp.Body()
	if !validateConfig(data, path == "/ci/running-config.txt") {
		return nil, errExport
	}
	return data, nil
}

func validExport(data []byte) bool {
	return validateConfig(data, false)
}

func validateConfig(data []byte, running bool) bool {
	if !bytes.HasPrefix(data, []byte("! $$")) || !bytes.Contains(data, []byte("\ninterface ")) || bytes.Contains(data, []byte("****")) || bytes.Contains(data, []byte("<redacted>")) || bytes.ContainsRune(data, 0) {
		return false
	}
	var checksum []byte
	body := data
	for bytes.HasPrefix(body, []byte("! $$")) {
		line, rest, ok := bytes.Cut(body, []byte("\n"))
		if !ok {
			return false
		}
		body = rest
		if value, found := bytes.CutPrefix(line, []byte("! $$$ Md5 checksum:")); found {
			if checksum != nil {
				return false
			}
			checksum = bytes.TrimSpace(value)
		}
	}
	// MD5 is the router's own transport checksum, not the local file identity.
	if checksum != nil {
		sum := md5.Sum(body)
		return bytes.EqualFold(checksum, []byte(hex.EncodeToString(sum[:])))
	}
	// Live data is never uploaded and must match the validated startup body.
	return running || bytes.HasSuffix(bytes.TrimSpace(body), []byte("\nend"))
}

func (c *client) UploadStartup(ctx context.Context, data []byte) error {
	if !validExport(data) {
		return errExport
	}
	api, err := gokeenrestapi.Common.GetApiClient()
	if err != nil {
		return safeError(ctx, "restore", err)
	}
	req := map[string]any{"put": map[string]any{"filename": "flash:startup-config", "size": len(data)}}
	res, err := api.R().SetContext(ctx).SetBody(req).Post("/rci/")
	if err != nil || !res.IsSuccess() {
		return safeError(ctx, "prepare startup-config upload", err)
	}
	var reply struct {
		Put struct {
			Port   string
			Status []struct{ Status string }
		}
		Status []struct{ Status string }
	}
	if json.Unmarshal(res.Body(), &reply) != nil {
		return errors.New("invalid upload handshake")
	}
	for _, st := range append(reply.Status, reply.Put.Status...) {
		if st.Status != "ok" && st.Status != "message" {
			return errors.New("upload handshake rejected")
		}
	}
	port, err := strconv.ParseUint(reply.Put.Port, 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid upload port")
	}
	// The port is a form value, never a destination. Stay on the authenticated origin.
	res, err = api.R().SetContext(ctx).
		SetMultipartFormData(map[string]string{"port": reply.Put.Port}).
		SetMultipartField("Filedata", "startup-config.txt", "text/plain", bytes.NewReader(data)).
		Post("/fui/")
	if err != nil || !res.IsSuccess() {
		return safeError(ctx, "upload startup-config", err)
	}
	// A successful HTTP transfer alone is not proof of persistence. The caller
	// additionally requires byte-for-byte readback before allowing a reboot.
	if body := bytes.TrimSpace(res.Body()); len(body) > 0 {
		var result map[string]json.RawMessage
		if json.Unmarshal(body, &result) != nil || result == nil {
			return errors.New("unexpected upload response")
		}
		for key, v := range result {
			if key != "status" {
				return errors.New("unrecognized upload result")
			}
			var statuses []struct{ Status string }
			if json.Unmarshal(v, &statuses) != nil || len(statuses) == 0 {
				return errors.New("invalid upload status")
			}
			for _, st := range statuses {
				if st.Status != "ok" && st.Status != "message" {
					return errors.New("startup-config upload rejected")
				}
			}
		}
	}
	return nil
}

func (c *client) Uptime(ctx context.Context) (time.Duration, error) {
	row, err := get[struct {
		Uptime json.Number `json:"uptime"`
	}](ctx, "/rci/show/system")
	if err != nil {
		return 0, err
	}
	n, err := row.Uptime.Int64()
	if err != nil || n < 0 || n > 1<<32 {
		return 0, errors.New("invalid router uptime")
	}
	return time.Duration(n) * time.Second, nil
}
func (c *client) Reboot(ctx context.Context) error { return execute(ctx, []string{"system reboot"}) }
