package keenetic

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/app"
)

func TestVerifyStartup(t *testing.T) {
	lines := []string{"! $$ hash", "interface Wireguard1", "interface Other", "object-group fqdn test", "    include example.org", "dns-proxy", "    route object-group test VPN auto", "ip route 192.0.2.0 255.255.255.0 VPN auto", "ip route 203.0.113.1 VPN auto", "ip route 192.0.2.3 Other auto", "end"}
	want := app.Expected{Groups: []app.DomainGroup{{Name: "test", Domains: []string{"example.org"}}}, Routes: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32"), netip.MustParsePrefix("192.0.2.0/24")}}
	for _, msg := range []any{lines, strings.Join(lines, "\r\n")} {
		data, _ := json.Marshal(msg)
		body := []byte(`[{"parse":{"message":` + string(data) + `}}]`)
		if err := verifyExport(body, "Wireguard1", "VPN", want); err != nil {
			t.Fatal(err)
		}
		for _, change := range [][2]string{{"example.org", "other.org"}, {"test VPN", "test Other"}, {"203.0.113.1", "203.0.113.2"}} {
			if err := verifyExport([]byte(strings.ReplaceAll(string(body), change[0], change[1])), "Wireguard1", "VPN", want); !errors.Is(err, app.ErrSnapshotMismatch) {
				t.Fatal(err)
			}
		}
		if err := verifyExport(body, "Other", "", app.Expected{Groups: []app.DomainGroup{}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, body := range []string{`401 secret`, `[{"parse":{"message":["! $$","interface Other","end"]}}]`, `[{"parse":{"message":["! $$","end"]}}]`, `[{"parse":{"message":["secret"]}}]`, `[{"parse":{"status":[{"status":"error","message":"secret"}],"message":["! $$","end"]}}]`, `[{"parse":{"message":["end"]}}]`} {
		if err := verifyExport([]byte(body), "Wireguard1", "", app.Expected{Routes: []netip.Prefix{}}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal(err)
		}
	}
}
