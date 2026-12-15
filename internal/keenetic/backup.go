package keenetic

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
)

func (*client) Startup(ctx context.Context) ([]byte, error) {
	const path = "/ci/startup-config.txt"
	api, err := gokeenrestapi.Common.GetApiClient()
	if err != nil {
		return nil, safeError(ctx, path, err)
	}
	if !strings.HasPrefix(api.BaseURL, "https://") {
		return nil, errors.New("configuration backup requires an HTTPS router URL")
	}
	resp, err := api.R().SetContext(ctx).Get(path)
	if err != nil {
		return nil, safeError(ctx, path, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", path, resp.StatusCode())
	}
	data := resp.Body()
	if !validExport(data) {
		return nil, errors.New("unrecognized or incomplete startup-config export")
	}
	return data, nil
}

func validExport(data []byte) bool {
	if !bytes.HasPrefix(data, []byte("! $$")) || !bytes.Contains(data, []byte("\ninterface ")) ||
		bytes.Contains(data, []byte("****")) || bytes.Contains(data, []byte("<redacted>")) || bytes.ContainsRune(data, 0) {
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
	return bytes.HasSuffix(bytes.TrimSpace(body), []byte("\nend"))
}
