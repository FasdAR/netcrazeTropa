package keenetic

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/app"
	"github.com/FasdAR/netcrazeTropa/internal/diagnostic"
	"github.com/FasdAR/netcrazeTropa/internal/settings"
	"github.com/noksa/gokeenapi/pkg/gokeenrestapi"
)

const testPassword = "secret-test-password"
const testCookie = "secret-test-cookie"

type routerFixture struct {
	mode      string
	mu        sync.Mutex
	requests  []string
	authPosts int
}

func (f *routerFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/auth" {
		if r.Method == http.MethodGet {
			w.Header().Set("X-Ndm-Realm", "Keenetic")
			w.Header().Set("X-Ndm-Challenge", "nonce")
			w.Header().Set("Set-Cookie", "session="+testCookie)
			w.WriteHeader(401)
			return
		}
		f.authPosts++
		var req struct{ Login, Password string }
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil || req.Login != "operator" || req.Password == testPassword || len(req.Password) != 64 || r.Header.Get("Cookie") != "session="+testCookie || f.mode == "auth-error" {
			w.WriteHeader(401)
		}
		return
	}
	if f.authPosts == 0 {
		w.WriteHeader(401)
		return
	}
	f.serveAPI(w, r)
}

func (f *routerFixture) serveAPI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/ci/startup-config.txt" {
		f.serveBackup(w, r)
		return
	}
	switch r.URL.Path {
	case "/rci/show/version":
		if f.mode == "bad-json" {
			_, _ = fmt.Fprint(w, `{`)
			return
		}
		_, _ = fmt.Fprint(w, `{"model":"Keenetic Test","ndm":{"exact":"5.1.2"}}`)
	case "/rci/show/interface":
		_, _ = fmt.Fprint(w, `{"alias":{"id":"Wireguard1","interface-name":"VPN"},"other":{"id":"GigabitEthernet0"}}`)
	case "/rci/object-group/fqdn":
		groups := map[string]any{"manual": struct{}{}, "shared": struct{}{}, "other": struct{}{}, "unbound": struct{}{}}
		if f.mode == "verify" {
			groups["manual"] = json.RawMessage(`{"include":[{"address":"example.com"},{"address":"foo.org"}]}`)
		}
		if (f.mode != "dns-object-unchanged" && slices.Contains(f.requests, "no object-group fqdn manual")) ||
			(f.mode == "dns-hidden-object" && slices.Contains(f.requests, "no dns-proxy route object-group manual Wireguard1")) {
			delete(groups, "manual")
		}
		_ = json.NewEncoder(w).Encode(groups)
	case "/rci/dns-proxy/route":
		rows := []string{`{"group":"shared","interface":"Wireguard2"}`, `{"group":"other","interface":"Wireguard2"}`}
		for _, group := range []string{"manual", "shared"} {
			if f.mode == "dns-unchanged" || !slices.Contains(f.requests, "no dns-proxy route object-group "+group+" Wireguard1") {
				rows = append(rows, fmt.Sprintf(`{"group":%q,"interface":"Wireguard1"}`, group))
			}
		}
		_, _ = fmt.Fprint(w, "["+strings.Join(rows, ",")+"]")
	case "/rci/ip/route":
		rows := []string{`{"host":"203.0.113.1","interface":"Wireguard2"}`, `{"host":"198.51.100.7","interface":"Wireguard1","dynamic":true}`}
		if f.mode == "routes-unchanged" || !slices.Contains(f.requests, "no ip route 192.0.2.1 Wireguard1") {
			rows = append(rows, `{"host":"192.0.2.1","interface":"Wireguard1"}`)
		}
		if f.mode == "routes-unchanged" || !slices.Contains(f.requests, "no ip route 198.51.100.0 255.255.255.0 Wireguard1") {
			rows = append(rows, `{"network":"198.51.100.0","mask":"255.255.255.0","interface":"Wireguard1","auto":true}`)
		}
		_, _ = fmt.Fprint(w, "["+strings.Join(rows, ",")+"]")
	case "/rci/":
		var req []struct{ Parse string }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(400)
			return
		}
		results := make([]string, 0, len(req))
		for _, cmd := range req {
			f.requests = append(f.requests, cmd.Parse)
			result := `{"parse":{"status":[{"status":"message","message":"operation completed"}]}}`
			if f.mode == "command-error" {
				result = `{"parse":{"status":[{"status":"error","code":"test","message":"` + testCookie + `"}]}}`
			}
			results = append(results, result)
		}
		_, _ = fmt.Fprint(w, "["+strings.Join(results, ",")+"]")
	default:
		w.WriteHeader(404)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type observation struct {
	Requests  []string
	AuthPosts int
}

func runRouterCase(t *testing.T, mode string) observation {
	t.Helper()
	resultFile := filepath.Join(t.TempDir(), "observed.json")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRouterChild$")
	cmd.Env = append(os.Environ(), "TROPA_TEST_MODE="+mode, "TROPA_TEST_RESULT="+resultFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if strings.Contains(string(out), testPassword) || strings.Contains(string(out), testCookie) {
		t.Fatal("adapter leaked credentials")
	}
	data, err := os.ReadFile(resultFile)
	if err != nil {
		t.Fatal(err)
	}
	var result observation
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRouterChild(t *testing.T) {
	mode := os.Getenv("TROPA_TEST_MODE")
	if mode == "" {
		t.Skip("subprocess only")
	}
	if strings.HasPrefix(mode, "token-") {
		testTokenChild(t, mode)
		return
	}
	if strings.HasPrefix(mode, "awg-") {
		testAWGChild(t, mode)
		return
	}
	fixture := &routerFixture{mode: mode}
	url := "http://router.test"
	if strings.HasPrefix(mode, "backup") && mode != "backup-http" {
		url = "https://router.test"
	}
	r, err := Open(settings.Router{URL: url, Name: "home", Login: "operator", Password: testPassword, InterfaceID: "Wireguard1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Close(); err != nil {
			t.Error(err)
		}
	})
	httpClient, err := gokeenrestapi.Common.GetApiClient()
	if err != nil {
		t.Fatal(err)
	}
	httpClient.GetClient().Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if mode == "transport-error" && request.Method == http.MethodPost && request.URL.Path == "/rci/" {
			fixture.requests = append(fixture.requests, "mutation attempted")
			return nil, errors.New("response lost after attempted mutation")
		}
		w := httptest.NewRecorder()
		fixture.ServeHTTP(w, request)
		response := w.Result()
		response.Request = request
		return response, nil
	})
	t.Cleanup(func() {
		data, err := json.Marshal(observation{fixture.requests, fixture.authPosts})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(os.Getenv("TROPA_TEST_RESULT"), data, 0600); err != nil {
			t.Fatal(err)
		}
	})
	info, err := r.Info(t.Context())
	if mode == "bad-json" {
		if err == nil || !strings.Contains(diagnostic.Reveal(err).Error(), "unexpected end of JSON input") {
			t.Fatalf("missing JSON detail: %v", err)
		}
		return
	}
	if mode == "auth-error" {
		if err == nil {
			t.Fatal("authenticated unexpectedly")
		}
		fmt.Fprintln(os.Stderr, err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "Keenetic Test" || info.NDMS != "5.1.2" || !slices.Equal(info.InterfaceIDs, []string{"GigabitEthernet0", "Wireguard1"}) {
		t.Fatalf("unexpected info: %+v", info)
	}
	if strings.HasPrefix(mode, "backup") {
		testBackup(t, r.(app.BackupRouter), mode)
		return
	}
	switch mode {
	case "verify":
		want := app.Expected{Groups: []app.DomainGroup{{Name: "manual", Domains: []string{"foo.org", "example.com"}}, {Name: "shared"}}, Routes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("192.0.2.1/32")}}
		check := func(ok bool) {
			t.Helper()
			if err := r.VerifyLive(t.Context(), "Wireguard1", want); (err == nil) != ok {
				t.Fatalf("ok=%v err=%v", ok, err)
			}
		}
		check(true)
		want.Groups[0].Domains[0] = "wrong.org"
		check(false)
		want.Groups[0].Domains[0] = "foo.org"
		want.Groups[1].Name = "other"
		check(false)
		want.Groups = nil
		check(true)
		want.Routes[0] = netip.MustParsePrefix("198.51.101.0/24")
		check(false)
	case "dns", "dns-hidden-object", "dns-object-unchanged", "dns-unchanged", "command-error", "transport-error":
		err = r.DeleteDNS(t.Context(), "Wireguard1", []string{"manual", "shared", "other"})
		if mode == "command-error" || mode == "transport-error" {
			if err == nil {
				t.Fatal("RCI status error ignored")
			}
			want := "response lost after attempted mutation"
			if mode == "command-error" {
				want = testCookie
				if !errors.Is(err, app.ErrMutationRejected) {
					t.Fatal("lost mutation rejection")
				}
			}
			if strings.Contains(err.Error(), want) || !strings.Contains(diagnostic.Reveal(err).Error(), want) {
				t.Fatal("expected original cause only in detailed output")
			}
			fmt.Fprintln(os.Stderr, err)
			return
		}
	case "routes", "routes-unchanged":
		routes, readErr := r.StaticRoutes(t.Context(), "Wireguard1")
		if readErr != nil {
			t.Fatal(readErr)
		}
		if len(routes) != 2 {
			t.Fatalf("unexpected static routes %v", routes)
		}
		err = r.DeleteRoutes(t.Context(), "Wireguard1", routes)
	}
	if strings.HasSuffix(mode, "-unchanged") {
		if err == nil || !strings.Contains(err.Error(), "still") {
			t.Fatalf("expected failed verification, got %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestVerifyLive(t *testing.T) { runRouterCase(t, "verify") }

func TestMalformedJSONDetail(t *testing.T) { runRouterCase(t, "bad-json") }

func TestTokenAuth(t *testing.T) {
	if _, err := Open(settings.Router{URL: "http://router.test", Token: "example"}); err == nil {
		t.Fatal("accepted token over HTTP")
	}
	got := runRouterCase(t, "token-ok").Requests
	want := []string{"GET /rci/show/version", "GET /rci/show/interface", "POST /rci/", "GET /ci/startup-config.txt"}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestTokenRejected(t *testing.T) {
	for _, mode := range []string{"token-401", "token-redirect"} {
		got := runRouterCase(t, mode).Requests
		if !slices.Equal(got, []string{"GET /rci/show/version", "POST /rci/", "GET /ci/startup-config.txt"}) {
			t.Fatal(mode, got)
		}
	}
}

func testTokenChild(t *testing.T, mode string) {
	var mu sync.Mutex
	var observed observation
	var fixture routerFixture
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		observed.Requests = append(observed.Requests, r.Method+" "+r.URL.Path)
		if r.Header.Get("X-NDMA-TKN") != "example" || r.Header.Get("Cookie") != "" {
			t.Error("expected only token authentication")
		}
		switch mode {
		case "token-401":
			http.Error(w, "example", http.StatusUnauthorized)
		case "token-redirect":
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
		default:
			w.Header().Set("Content-Type", "application/json")
			fixture.serveAPI(w, r)
		}
	}))
	defer srv.Close()
	// Trust only this test server in the isolated child process.
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	x509.SetFallbackRoots(roots)
	r, err := Open(settings.Router{URL: srv.URL, Token: "example", InterfaceID: "Wireguard1"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = Close() }()
	_, infoErr := r.Info(t.Context())
	saveErr := r.Save(t.Context())
	_, backupErr := r.(app.BackupRouter).Startup(t.Context())
	for _, err := range []error{infoErr, saveErr, backupErr} {
		if (err == nil) != (mode == "token-ok") || (err != nil && strings.Contains(err.Error(), "example")) {
			t.Fatal("unexpected result or leaked token", mode)
		}
		if mode == "token-401" && (strings.Contains(err.Error(), "401") || !strings.Contains(diagnostic.Reveal(err).Error(), "401 Unauthorized")) {
			t.Fatal("expected HTTP 401 only in detailed output")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	data, err := json.Marshal(observed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("TROPA_TEST_RESULT"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestInfoAuthenticated(t *testing.T) {
	f := runRouterCase(t, "info")
	if f.AuthPosts != 1 {
		t.Fatalf("auth posts = %d", f.AuthPosts)
	}
}
func TestAuthenticationErrorDoesNotLeakCredentials(t *testing.T) { runRouterCase(t, "auth-error") }
func TestDNSDeletesTargetBindingButKeepsSharedObject(t *testing.T) {
	for _, mode := range []string{"dns", "dns-hidden-object", "dns-object-unchanged"} {
		t.Run(mode, func(t *testing.T) {
			f := runRouterCase(t, mode)
			want := []string{"no dns-proxy route object-group manual Wireguard1", "no dns-proxy route object-group shared Wireguard1", "no object-group fqdn manual"}
			if !slices.Equal(f.Requests, want) {
				t.Fatalf("commands %v", f.Requests)
			}
		})
	}
}
func TestStaticRoutesOnlySelectedInterface(t *testing.T) {
	f := runRouterCase(t, "routes")
	want := []string{"no ip route 192.0.2.1 Wireguard1", "no ip route 198.51.100.0 255.255.255.0 Wireguard1"}
	if !slices.Equal(f.Requests, want) {
		t.Fatalf("commands %v", f.Requests)
	}
}
func TestDeletionRejectsInformationalResponseWithoutChange(t *testing.T) {
	t.Run("DNS", func(t *testing.T) {
		f := runRouterCase(t, "dns-unchanged")
		if len(f.Requests) != 2 {
			t.Fatalf("must not delete objects while bindings remain: %v", f.Requests)
		}
	})
	t.Run("routes", func(t *testing.T) { runRouterCase(t, "routes-unchanged") })
}

func TestMutationIsNotRetriedAfterTransportError(t *testing.T) {
	f := runRouterCase(t, "transport-error")
	if !slices.Equal(f.Requests, []string{"mutation attempted"}) {
		t.Fatalf("mutation attempts: %v", f.Requests)
	}
}

func TestCommandErrorStopsMutation(t *testing.T) {
	f := runRouterCase(t, "command-error")
	want := []string{"no dns-proxy route object-group manual Wireguard1", "no dns-proxy route object-group shared Wireguard1"}
	if !slices.Equal(f.Requests, want) {
		t.Fatalf("unexpected commands after failed unbind: %v", f.Requests)
	}
}
