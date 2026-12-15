package keenetic

import (
	"crypto/md5"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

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

func (f *routerFixture) serveBackup(w http.ResponseWriter, r *http.Request) {
	f.requests = append(f.requests, r.Method+" "+r.URL.String())
	w.Header().Set("Content-Type", "application/octet-stream")
	switch f.mode {
	case "backup-html":
		_, _ = fmt.Fprint(w, "<html>login</html>")
	case "backup-short":
		_, _ = fmt.Fprint(w, strings.TrimSuffix(rawConfig, "end\r\n"))
	case "backup-redirect":
		w.WriteHeader(http.StatusFound)
	case "backup-mask":
		_, _ = fmt.Fprint(w, strings.Replace(rawConfig, "end", "password ********\r\nend", 1))
	default:
		_, _ = fmt.Fprint(w, rawConfig)
	}
}

func testBackup(t *testing.T, r app.BackupRouter, mode string) {
	b, err := r.Startup(t.Context())
	if mode == "backup" {
		if err != nil || string(b) != rawConfig {
			t.Fatal("startup", err)
		}
	} else if err == nil {
		t.Fatal("invalid download accepted")
	}
}

func TestBackupTransfer(t *testing.T) {
	for _, mode := range []string{"backup", "backup-html", "backup-short", "backup-mask", "backup-redirect", "backup-http"} {
		t.Run(mode, func(t *testing.T) {
			got := runRouterCase(t, mode)
			want := []string{"GET https://router.test/ci/startup-config.txt"}
			if mode == "backup-http" {
				want = nil
			}
			if !slices.Equal(got.Requests, want) {
				t.Fatal(got.Requests)
			}
		})
	}
}
