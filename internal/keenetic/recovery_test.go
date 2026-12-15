package keenetic

import (
	"crypto/md5"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FasdAR/netcrazeTropa/internal/app"
)

const rawConfig = "! $$$ Agent: test\r\n! $$$ Model: Giga\r\ninterface Wireguard1\r\nend\r\n"

func TestConfigChecksum(t *testing.T) {
	body := "interface Wireguard1\r\n!\r\n"
	header := fmt.Sprintf("! $$$ Model: Giga\r\n! $$$ Md5 checksum: %x\r\n", md5.Sum([]byte(body)))
	if !validExport([]byte(header + body)) {
		t.Fatal("checksum-bearing backup without end rejected")
	}
	if validExport([]byte(header + body + "end\r\n")) {
		t.Fatal("bad checksum accepted")
	}
}

func (f *routerFixture) serveRecovery(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/rci/show/running-config":
		switch f.mode {
		case "recovery-live-error":
			_, _ = fmt.Fprint(w, `{"status":[{"status":"error","code":"3867644","message":"private"}],"message":["interface Wireguard1","end"]}`)
		case "recovery-live-empty":
			_, _ = fmt.Fprint(w, `{"message":[]}`)
		case "recovery-live-mask":
			_, _ = fmt.Fprint(w, `{"message":["interface Wireguard1","    password ****","end"]}`)
		case "recovery-live-invalid":
			_, _ = fmt.Fprint(w, `{"message":"private"}`)
		default:
			_, _ = fmt.Fprint(w, `{"message":["interface Wireguard1","    ip mtu 1200","end"]}`)
		}
	case "/ci/startup-config.txt":
		if r.URL.Scheme != "https" {
			f.requests = append(f.requests, "insecure export")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		switch f.mode {
		case "recovery-html":
			_, _ = fmt.Fprint(w, "<html>login</html>")
		case "recovery-short":
			_, _ = fmt.Fprint(w, rawConfig[:len(rawConfig)-6])
		case "recovery-redirect":
			w.WriteHeader(302)
		case "recovery-mask":
			_, _ = fmt.Fprint(w, strings.Replace(rawConfig, "end", "password ********\r\nend", 1))
		default:
			_, _ = fmt.Fprint(w, rawConfig)
		}
	case "/rci/show/system":
		if f.authPosts == 1 {
			w.WriteHeader(401)
			return true
		}
		_, _ = fmt.Fprint(w, `{"uptime":"42"}`)
	case "/rci/":
		var req struct {
			Put struct {
				Filename string
				Size     int
			}
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Put.Filename != "flash:startup-config" || req.Put.Size != len(rawConfig) {
			w.WriteHeader(400)
			return true
		}
		f.requests = append(f.requests, "put")
		if f.mode == "recovery-port" {
			_, _ = fmt.Fprint(w, `{"put":{"port":"bad"}}`)
		} else {
			_, _ = fmt.Fprint(w, `{"put":{"port":"1234"}}`)
		}
	case "/fui/":
		f.requests = append(f.requests, "upload")
		file, h, err := r.FormFile("Filedata")
		if err != nil {
			w.WriteHeader(400)
			return true
		}
		defer func() { _ = file.Close() }()
		b, _ := io.ReadAll(file)
		if string(b) != rawConfig || h.Filename != "startup-config.txt" || r.FormValue("port") != "1234" {
			w.WriteHeader(400)
			return true
		}
		if f.mode == "recovery-denied" {
			w.WriteHeader(403)
		}
		if f.mode == "recovery-error" {
			_, _ = fmt.Fprint(w, `{"status":[{"status":"error"}]}`)
		} else {
			_, _ = fmt.Fprint(w, `{}`)
		}
	default:
		return false
	}
	return true
}

func testRecovery(t *testing.T, r app.RecoveryRouter, mode string) {
	ctx := t.Context()
	switch mode {
	case "recovery-lost":
		if r.Reboot(ctx) == nil {
			t.Fatal("lost response")
		}
		return
	case "recovery-live-error", "recovery-live-empty", "recovery-live-mask", "recovery-live-invalid":
		if _, err := r.Running(ctx); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid live response accepted or leaked", err)
		}
		return
	case "recovery-http", "recovery-html", "recovery-short", "recovery-redirect", "recovery-mask":
		if _, err := r.Startup(ctx); err == nil {
			t.Fatal("invalid download accepted")
		}
		return
	case "recovery":
		if d, err := r.Uptime(ctx); err != nil || d != 42*time.Second {
			t.Fatal(d, err)
		}
		if b, err := r.Startup(ctx); err != nil || string(b) != rawConfig {
			t.Fatal("startup", err)
		}
		if b, err := r.Running(ctx); err != nil || string(b) != "interface Wireguard1\n    ip mtu 1200\nend" {
			t.Fatal("running", err)
		}
	}
	if err := r.UploadStartup(ctx, []byte(rawConfig)); (err == nil) != (mode == "recovery") {
		t.Fatal(mode, err)
	}
}
func TestRecoveryTransfer(t *testing.T) {
	for _, suffix := range []string{"", "-html", "-short", "-mask", "-redirect", "-port", "-denied", "-error", "-lost", "-http", "-live-error", "-live-empty", "-live-mask", "-live-invalid"} {
		t.Run("recovery"+suffix, func(t *testing.T) {
			got := runRouterCase(t, "recovery"+suffix)
			var want []string
			switch suffix {
			case "":
				if got.AuthPosts != 2 {
					t.Fatal("reauth")
				}
				fallthrough
			case "-denied", "-error":
				want = []string{"put", "upload"}
			case "-port":
				want = []string{"put"}
			case "-lost":
				want = []string{"mutation attempted"}
			}
			if !slices.Equal(got.Requests, want) {
				t.Fatal(got.Requests)
			}
		})
	}
}
