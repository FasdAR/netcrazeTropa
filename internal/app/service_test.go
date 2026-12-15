package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FasdAR/netcrazeTropa/internal/settings"
)

type serviceCatalog struct {
	records        map[Kind][]string
	emptyService   string
	domainLists    map[string][]string
	err            error
	syncs, lookups int
}

func (c *serviceCatalog) Sync(context.Context) error { c.syncs++; return c.err }
func (c *serviceCatalog) Lookup(service string, kind Kind) ([]string, error) {
	c.lookups++
	if service == c.emptyService {
		return nil, c.err
	}
	if kind == Domain && c.domainLists != nil {
		return c.domainLists[service], c.err
	}
	return c.records[kind], c.err
}

type serviceRouter struct {
	infoRouter
	recoveryFixture
	verified          *Expected
	verifyErr         error
	saveErr           error
	startup           func(context.Context, Expected) error
	callsAtVerify     int
	bindings          []DNSBinding
	routes            []netip.Prefix
	calls, deletedDNS []string
	addedDNS          []DomainGroup
	batchSizes        []int
	failDelete        bool
}

func (r *serviceRouter) DNSBindings(context.Context) ([]DNSBinding, error) { return r.bindings, nil }
func (r *serviceRouter) StaticRoutes(_ context.Context, iface string) ([]netip.Prefix, error) {
	if iface != "Wireguard1" {
		return nil, fmt.Errorf("unexpected interface %s", iface)
	}
	return r.routes, nil
}
func (r *serviceRouter) DeleteDNS(_ context.Context, iface string, names []string) error {
	r.deletedDNS = names
	r.calls = append(r.calls, "delete DNS "+iface)
	if r.failDelete {
		return errors.New("failed")
	}
	return nil
}
func (r *serviceRouter) AddDNS(_ context.Context, iface string, groups []DomainGroup) error {
	r.addedDNS = groups
	r.calls = append(r.calls, "add DNS "+iface)
	return nil
}
func (r *serviceRouter) DeleteRoutes(_ context.Context, iface string, routes []netip.Prefix) error {
	r.calls = append(r.calls, "delete routes "+iface)
	if len(routes) != 1 || routes[0].String() != "192.0.2.0/24" {
		return fmt.Errorf("unexpected routes %v", routes)
	}
	if r.failDelete {
		return errors.New("failed")
	}
	return nil
}
func (r *serviceRouter) AddRoutes(_ context.Context, iface string, routes []netip.Prefix) error {
	r.calls = append(r.calls, "add routes "+iface)
	r.batchSizes = append(r.batchSizes, len(routes))
	return nil
}
func (r *serviceRouter) Save(context.Context) error {
	r.calls = append(r.calls, "save")
	return r.saveErr
}
func (r *serviceRouter) VerifyStartup(ctx context.Context, iface string, want Expected) error {
	if r.startup != nil {
		return r.startup(ctx, want)
	}
	return nil
}

func serviceSetup(t *testing.T, kinds string) (*App, *serviceRouter, *serviceCatalog, *int) {
	t.Helper()
	a, path, _ := setup(t)
	a.Backups.Executable = func() (string, error) { return filepath.Join(filepath.Dir(path), "tropa"), nil }
	if kinds != "" {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "services.yaml"), []byte("services: {youtube: ["+kinds+"]}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.State.Save(settings.Selection{ConfigPath: path, RouterName: "home"}); err != nil {
		t.Fatal(err)
	}
	c := &serviceCatalog{records: map[Kind][]string{Domain: {"example.com"}, CIDR: {"198.51.100.0/24"}}}
	r := &serviceRouter{infoRouter: infoRouter{info: RouterInfo{Name: "Keenetic", NDMS: "5.1", InterfaceIDs: []string{"Wireguard1"}}}, bindings: []DNSBinding{{"manual", "Wireguard1"}, {"foreign", "Wireguard2"}, {"unbound", ""}}, routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	opens := 0
	a.Open = func(cfg settings.Router) (Router, error) {
		opens++
		if cfg.Name != "home" {
			t.Fatalf("unexpected router %s", cfg.Name)
		}
		return r, nil
	}
	a.Catalog = c
	return a, r, c, &opens
}

func (r *serviceRouter) VerifyLive(_ context.Context, iface string, want Expected) error {
	if iface != "Wireguard1" {
		return errors.New("wrong scope")
	}
	r.verified = &want
	r.callsAtVerify = len(r.calls)
	return r.verifyErr
}

func TestSaveOrder(t *testing.T) {
	a, r, _, _ := serviceSetup(t, "domain, cidr")
	r.verifyErr = errors.New("mismatch")
	if err := a.UpdateService(t.Context()); !errors.Is(err, r.verifyErr) || slices.Contains(r.calls, "save") {
		t.Fatalf("err=%v calls=%v", err, r.calls)
	}
	if r.verified == nil || len(r.verified.Groups) == 0 || len(r.verified.Routes) == 0 || r.callsAtVerify != 4 {
		t.Fatal("wrong verification plan or order")
	}
	for _, kind := range []Kind{Domain, CIDR} {
		a, r, _, _ = serviceSetup(t, "domain, cidr")
		if err := a.DeleteInterfaceData(t.Context(), kind); err != nil {
			t.Fatal(err)
		}
		if r.verified == nil || (r.verified.Groups != nil) != (kind == Domain) || (r.verified.Routes != nil) != (kind == CIDR) || len(r.verified.Groups)+len(r.verified.Routes) != 0 || r.callsAtVerify != 1 {
			t.Fatal("wrong deletion scope")
		}
	}
}

func TestUpdateServiceOrderAndScope(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain, cidr")
	if err := a.UpdateService(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"delete DNS Wireguard1", "add DNS Wireguard1", "delete routes Wireguard1", "add routes Wireguard1", "save"}
	if !slices.Equal(r.calls, want) || !slices.Equal(r.deletedDNS, []string{"manual"}) || c.syncs != 0 {
		t.Fatalf("scope or order: %v, deleted %v, syncs %d", r.calls, r.deletedDNS, c.syncs)
	}
}

func TestUpdateSkipsSingleLabelRulesWithWarning(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain")
	c.records[Domain] = []string{"bbc", "bbc.co.uk", "BBC.COM."}
	var progress bytes.Buffer
	a.Progress = &progress
	if err := a.UpdateService(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(r.addedDNS) != 1 || !slices.Equal(r.addedDNS[0].Domains, []string{"bbc.co.uk", "bbc.com"}) {
		t.Fatalf("unexpected uploads: %v", r.addedDNS)
	}
	if !strings.Contains(progress.String(), "skipped 1 single-label domain rule") {
		t.Fatalf("missing skip warning: %s", progress.String())
	}
}

func TestUpdateSkipsEmptyServiceAndUpdatesOthers(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain")
	s, err := a.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(s.ConfigPath), "services.yaml")
	if err := os.WriteFile(path, []byte("services: {stitch: [domain], youtube: [domain]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.emptyService = "stitch"
	var progress bytes.Buffer
	a.Progress = &progress
	if err := a.UpdateService(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(progress.String(), "service stitch (domain): no data, skipped") {
		t.Fatalf("missing warning: %s", &progress)
	}
	if len(r.addedDNS) != 1 || r.addedDNS[0].Name != "tropa_youtube_1" || !slices.Equal(r.calls, []string{"delete DNS Wireguard1", "add DNS Wireguard1", "save"}) {
		t.Fatalf("unexpected uploads or calls: %v, %v", r.addedDNS, r.calls)
	}
}

func TestUpdateKeepsCanonicalDomainsInFirstConfiguredGroup(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain")
	s, err := a.State.Load()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(s.ConfigPath), "services.yaml")
	if err := os.WriteFile(path, []byte("services: {x: [domain], grok: [domain], youtube: [domain]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.domainLists = map[string][]string{
		"x":       {"WWW.X.AI.", "x.ai", "www.example.com", "api.x.ai"},
		"grok":    {"x.ai", "example.com", "www.grok.com"},
		"youtube": {"www.x.ai"},
	}
	if err := a.UpdateService(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []DomainGroup{
		{Name: "tropa_x_1", Domains: []string{"api.x.ai", "example.com", "x.ai"}},
		{Name: "tropa_grok_1", Domains: []string{"grok.com"}},
	}
	if !slices.EqualFunc(r.addedDNS, want, func(a, b DomainGroup) bool {
		return a.Name == b.Name && slices.Equal(a.Domains, b.Domains)
	}) {
		t.Fatalf("got groups %v, want %v", r.addedDNS, want)
	}
}

func TestUpdateLeavesEmptyTypesUntouched(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		domains, routes, calls []string
	}{
		{name: "empty CIDR", domains: []string{"example.com"}, calls: []string{"delete DNS Wireguard1", "add DNS Wireguard1", "save"}},
		{name: "empty domains", routes: []string{"198.51.100.0/24"}, calls: []string{"delete routes Wireguard1", "add routes Wireguard1", "save"}},
		{name: "no usable entries", domains: []string{"bbc", "_domainkey.youtube.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, r, c, opens := serviceSetup(t, "domain, cidr")
			c.records[Domain], c.records[CIDR] = tc.domains, tc.routes
			if err := a.UpdateService(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.calls, tc.calls) || (len(tc.calls) == 0 && *opens != 0) {
				t.Fatalf("opens=%d, mutations=%v", *opens, r.calls)
			}
		})
	}
}

func TestUpdateSkipsUnsupportedDNSNames(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain")
	c.records[Domain] = []string{"_domainkey.youtube.com", "bad..example.com", "youtube.com"}
	var progress bytes.Buffer
	a.Progress = &progress
	if err := a.UpdateService(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(r.addedDNS) != 1 || !slices.Equal(r.addedDNS[0].Domains, []string{"youtube.com"}) {
		t.Fatalf("unexpected uploads: %v", r.addedDNS)
	}
	if !strings.Contains(progress.String(), "skipped 2 unsupported domain rule(s)") {
		t.Fatalf("missing skip warning: %s", &progress)
	}
}

func TestUpdateBoundaries(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain, cidr")
	c.records[Domain] = nil
	for i := range 301 {
		c.records[Domain] = append(c.records[Domain], fmt.Sprintf("d%d.example.com", i))
	}
	c.records[CIDR] = nil
	for i := range 1025 {
		c.records[CIDR] = append(c.records[CIDR], fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	if err := a.UpdateService(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(r.addedDNS) != 2 || r.addedDNS[0].Name != "tropa_youtube_1" || r.addedDNS[1].Name != "tropa_youtube_2" || len(r.addedDNS[0].Domains) != 300 || len(r.addedDNS[1].Domains) != 1 || !slices.Equal(r.batchSizes, []int{1024, 1}) {
		t.Fatalf("wrong shape: %d groups, batches %v", len(r.addedDNS), r.batchSizes)
	}
}

func TestUpdateRejectsForeignNameCollision(t *testing.T) {
	a, r, _, _ := serviceSetup(t, "domain")
	r.bindings = append(r.bindings, DNSBinding{"tropa_youtube_1", "Wireguard1"}, DNSBinding{"tropa_youtube_1", "Wireguard2"})
	if err := a.UpdateService(t.Context()); err == nil || len(r.calls) != 0 {
		t.Fatalf("shared collision: err=%v calls=%v", err, r.calls)
	}
}

func TestUpdateFailsBeforeAnyMutation(t *testing.T) {
	for _, name := range []string{"missing snapshot", "invalid final CIDR", "absent interface", "disabled"} {
		t.Run(name, func(t *testing.T) {
			a, r, c, _ := serviceSetup(t, "domain, cidr")
			switch name {
			case "missing snapshot":
				c.err = errors.New("missing snapshot")
			case "invalid final CIDR":
				for i := range 301 {
					c.records[CIDR] = append(c.records[CIDR], fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
				}
				c.records[CIDR] = append(c.records[CIDR], "invalid")
			case "absent interface":
				r.info.InterfaceIDs = nil
			case "disabled":
				s, err := a.State.Load()
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(s.ConfigPath, []byte(strings.Replace(twoRouters, "update: true", "update: false", 1)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := a.UpdateService(t.Context())
			if (err == nil) != (name == "disabled") || len(r.calls) != 0 {
				t.Fatalf("err=%v calls=%v", err, r.calls)
			}
		})
	}
}

func TestUpdateOnlyRequestedType(t *testing.T) {
	for _, kind := range []string{"domain", "cidr"} {
		t.Run(kind, func(t *testing.T) {
			a, r, _, _ := serviceSetup(t, kind)
			if err := a.UpdateService(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := []string{"delete DNS Wireguard1", "add DNS Wireguard1", "save"}
			if kind == "cidr" {
				want = []string{"delete routes Wireguard1", "add routes Wireguard1", "save"}
			}
			if !slices.Equal(r.calls, want) {
				t.Fatalf("calls %v", r.calls)
			}
		})
	}
}

func TestDeleteInterfaceData(t *testing.T) {
	for _, tc := range []struct {
		name        string
		kind        Kind
		empty, fail bool
		want        []string
	}{
		{name: "domains", kind: Domain, want: []string{"delete DNS Wireguard1", "save"}},
		{name: "routes", kind: CIDR, want: []string{"delete routes Wireguard1", "save"}},
		{name: "empty", kind: Domain, empty: true},
		{name: "failure", kind: CIDR, fail: true, want: []string{"delete routes Wireguard1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, r, c, _ := serviceSetup(t, "")
			if tc.empty {
				r.bindings = nil
			}
			r.failDelete = tc.fail
			err := a.DeleteInterfaceData(t.Context(), tc.kind)
			if (err != nil) != tc.fail || tc.fail && !strings.Contains(err.Error(), "partially") {
				t.Fatalf("error %v", err)
			}
			if !slices.Equal(r.calls, tc.want) || c.syncs+c.lookups != 0 {
				t.Fatalf("calls %v, syncs %d, lookups %d", r.calls, c.syncs, c.lookups)
			}
			if tc.name == "domains" && !slices.Equal(r.deletedDNS, []string{"manual"}) {
				t.Fatalf("deleted %v", r.deletedDNS)
			}
		})
	}
}

func TestUpdateRepoOnlySyncs(t *testing.T) {
	a, _, c, opens := serviceSetup(t, "")
	if err := a.UpdateRepo(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.syncs != 1 || *opens != 0 {
		t.Fatalf("syncs: %d, opens: %d", c.syncs, *opens)
	}
}
