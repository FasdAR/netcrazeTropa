package keenetic

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
)

const awgPrivateFixture = "test-private-fixture-not-a-real-key"
const awgFixture = "[Interface]\nPrivateKey = " + awgPrivateFixture + "\nAddress = 192.0.2.2/24\n[Peer]\nPublicKey = fixture-public-key\nAllowedIPs = 0.0.0.0/0\n"

func TestAWGAdapter(t *testing.T) {
	for _, mode := range []string{"preview", "apply", "interpolation", "multiple-peers", "http-error", "non-wireguard", "malformed", "wrong-target", "missing-status", "rejected", "unknown-status", "wrong-scope"} {
		t.Run(mode, func(t *testing.T) {
			got := runRouterCase(t, "awg-"+mode)
			var want []string
			switch mode {
			case "preview":
				want = []string{"GET /rci/show/interface", "GET /rci/show/interface", "GET /rci/show/sc/interface/Wireguard7"}
			case "wrong-scope", "interpolation", "multiple-peers":
			case "non-wireguard":
				want = []string{"GET /rci/show/interface"}
			default:
				want = []string{"GET /rci/show/interface", "GET /rci/show/interface", "POST /rci/"}
			}
			if !slices.Equal(got.Requests, want) {
				t.Fatalf("requests=%v want %v", got.Requests, want)
			}
		})
	}
}

func testAWGChild(t *testing.T, mode string) {
	f := &routerFixture{mode: mode}
	router, err := Open(settings.Router{URL: "http://router.test", Name: "home", Login: "operator", Password: testPassword, InterfaceID: "Wireguard7"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Close(); err != nil {
			t.Error(err)
		}
	})
	c, err := gokeenrestapi.Common.GetApiClient()
	if err != nil {
		t.Fatal(err)
	}
	var requests []string
	c.GetClient().Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/auth" {
			f.ServeHTTP(w, r)
		} else if f.authPosts == 0 {
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			requests = append(requests, r.Method+" "+r.URL.Path)
			switch r.Method + " " + r.URL.Path {
			case "GET /rci/show/interface":
				kind := "Wireguard"
				if mode == "awg-non-wireguard" {
					kind = "Bridge"
				}
				_, _ = fmt.Fprintf(w, `{"Wireguard7":{"id":"Wireguard7","type":%q}}`, kind)
			case "GET /rci/show/sc/interface/Wireguard7":
				_, _ = fmt.Fprint(w, `{"ip":{"address":{"address":"192.0.2.1","mask":"255.255.255.0"}},"wireguard":{"peer":[]}}`)
			case "POST /rci/":
				var body struct {
					Interface map[string]struct {
						Wireguard struct {
							Import struct {
								Import   string
								Filename *string
							}
						}
					}
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error("invalid import JSON")
					w.WriteHeader(400)
					break
				}
				target := body.Interface["Wireguard7"].Wireguard.Import
				original, err := base64.StdEncoding.DecodeString(target.Import)
				if len(body.Interface) != 1 || target.Filename == nil || *target.Filename != "" || err != nil || string(original) != awgFixture {
					t.Error("incorrect interface, filename, or imported content")
					w.WriteHeader(400)
					break
				}
				status, id := "message", "Wireguard7"
				switch mode {
				case "awg-malformed":
					_, _ = fmt.Fprint(w, "{"+awgPrivateFixture)
				case "awg-wrong-target":
					id = "Wireguard1"
				case "awg-missing-status":
					_, _ = fmt.Fprint(w, `{"interface":{"Wireguard7":{"wireguard":{"import":{}}}}}`)
				case "awg-http-error":
					w.WriteHeader(http.StatusBadGateway)
				case "awg-rejected":
					status = "error"
				case "awg-unknown-status":
					status = "other"
				}
				if mode != "awg-malformed" && mode != "awg-missing-status" {
					_, _ = fmt.Fprintf(w, `{"interface":{"%s":{"wireguard":{"import":{"status":[{"status":"%s","message":%q}]}}}}}`, id, status, awgPrivateFixture)
				}
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}
		response := w.Result()
		response.Request = r
		return response, nil
	})
	t.Cleanup(func() {
		data, err := json.Marshal(observation{requests, f.authPosts})
		if err != nil {
			t.Error(err)
			return
		}
		if err := os.WriteFile(os.Getenv("TROPA_TEST_RESULT"), data, 0600); err != nil {
			t.Error(err)
		}
	})
	awg, ok := router.(app.AWGRouter)
	if !ok {
		t.Fatal("adapter does not implement AWG")
	}
	path := filepath.Join(t.TempDir(), "vpn.conf")
	contents := awgFixture
	switch mode {
	case "awg-interpolation":
		contents = strings.Replace(contents, "Address = 192.0.2.2/24", "Address = %(PrivateKey)s", 1)
	case "awg-multiple-peers":
		contents += "\n[Peer]\nPublicKey = fixture-second-peer\nAllowedIPs = 198.51.100.0/24\n"
	}
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "awg-wrong-scope":
		if _, err := awg.DiffAWG(t.Context(), path, "Wireguard1"); err == nil {
			t.Error("preview accepted wrong scope")
		}
		if _, err := awg.PrepareAWG(t.Context(), path, "Wireguard1"); err == nil {
			t.Error("prepare accepted wrong scope")
		}
	case "awg-interpolation", "awg-multiple-peers", "awg-non-wireguard":
		diff, err := awg.DiffAWG(t.Context(), path, "Wireguard7")
		if err == nil || diff != "" || strings.Contains(err.Error(), awgPrivateFixture) {
			t.Error("invalid preview must fail without a diff or secret")
		}
	case "awg-preview":
		diff, err := awg.DiffAWG(t.Context(), path, "Wireguard7")
		if err != nil || !strings.Contains(diff, "+Address = 192.0.2.2/24") || strings.Contains(diff, awgPrivateFixture) {
			t.Error("preview did not show a safe address change", err)
		}
	default:
		apply, err := awg.PrepareAWG(t.Context(), path, "Wireguard7")
		if err != nil {
			t.Fatal(err)
		}
		err = apply(t.Context())
		if (err == nil) != (mode == "awg-apply") {
			t.Error("unexpected import result", err != nil)
		}
		if err != nil && strings.Contains(err.Error(), awgPrivateFixture) {
			t.Error("import error leaked private key")
		}
	}
}
