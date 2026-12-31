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
	records         map[Kind][]string
	emptyService    string
	domainLists     map[string][]string
	cidrLists       map[string][]string
	err             error
	syncs, lookups  int
	queries         map[Kind][]string
	queriesBySource map[settings.Source]map[Kind][]string
}

func (c *serviceCatalog) Sync(context.Context) error { c.syncs++; return c.err }
func (c *serviceCatalog) Lookup(services []string, kind Kind, source settings.Source) ([]LookupResult, error) {
	c.lookups++
	if c.queries == nil {
		c.queries = make(map[Kind][]string)
		c.queriesBySource = make(map[settings.Source]map[Kind][]string)
	}
	c.queries[kind] = append(c.queries[kind], services...)
	if c.queriesBySource[source] == nil {
		c.queriesBySource[source] = make(map[Kind][]string)
	}
	c.queriesBySource[source][kind] = append(c.queriesBySource[source][kind], services...)
	if c.err != nil {
		return nil, c.err
	}
	results := make([]LookupResult, 0, len(services))
	for _, service := range services {
		values := c.records[kind]
		if service == c.emptyService {
			values = nil
		} else if kind == Domain && c.domainLists != nil {
			values = c.domainLists[service]
		} else if kind == CIDR && c.cidrLists != nil {
			values = c.cidrLists[service]
		}
		results = append(results, LookupResult{Service: service, Values: values})
	}
	return results, nil
}

type serviceRouter struct {
	infoRouter
	downloads         int
	downloadErr       error
	verified          *Expected
	verifyErr         error
	saveErr           error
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

func serviceSetup(t *testing.T, kinds string) (*App, *serviceRouter, *serviceCatalog, *int) {
	t.Helper()
	a, path, _ := setup(t)
	a.Backups.Executable = a.Executable
	if kinds != "" {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "services.yaml"), []byte("services: {youtube: {types: ["+kinds+"]}}\n"), 0600); err != nil {
			t.Fatal(err)
		}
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
	if err := a.UpdateService(t.Context(), "home"); !errors.Is(err, r.verifyErr) || slices.Contains(r.calls, "save") {
		t.Fatalf("err=%v calls=%v", err, r.calls)
	}
	if r.verified == nil || len(r.verified.Groups) == 0 || len(r.verified.Routes) == 0 || r.callsAtVerify != 4 {
		t.Fatal("wrong verification plan or order")
	}
	for _, kind := range []Kind{Domain, CIDR} {
		a, r, _, _ = serviceSetup(t, "domain, cidr")
		if err := a.DeleteInterfaceData(t.Context(), "home", kind); err != nil {
			t.Fatal(err)
		}
		if r.verified == nil || (r.verified.Groups != nil) != (kind == Domain) || (r.verified.Routes != nil) != (kind == CIDR) || len(r.verified.Groups)+len(r.verified.Routes) != 0 || r.callsAtVerify != 1 {
			t.Fatal("wrong deletion scope")
		}
	}
}

func TestUpdateServiceOrderAndScope(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain, cidr")
	if err := a.UpdateService(t.Context(), "home"); err != nil {
		t.Fatal(err)
	}
	want := []string{"delete DNS Wireguard1", "add DNS Wireguard1", "delete routes Wireguard1", "add routes Wireguard1", "save"}
	if !slices.Equal(r.calls, want) || !slices.Equal(r.deletedDNS, []string{"manual"}) || c.syncs != 0 {
		t.Fatalf("scope or order: %v, deleted %v, syncs %d", r.calls, r.deletedDNS, c.syncs)
	}
}

func TestUpdateSkipsEmptyServiceAndUpdatesOthers(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain")
	path := testServicesPath(t, a)
	if err := os.WriteFile(path, []byte("services: {stitch: {types: [domain]}, youtube: {types: [domain]}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.emptyService = "stitch"
	var progress bytes.Buffer
	a.Progress = &progress
	if err := a.UpdateService(t.Context(), "home"); err != nil {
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
	path := testServicesPath(t, a)
	if err := os.WriteFile(path, []byte("services: {x: {types: [domain]}, grok: {types: [domain]}, youtube: {types: [domain]}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.domainLists = map[string][]string{
		"x":       {"api.X.ai", "www.ai", "x.ai", "x.ai", "", "rr2.sn-4g5ednsz.googlevideo.com", "co.uk"},
		"grok":    {"grok.com", "cdn.x.ai", "api.example.co.uk", "example.co.uk"},
		"youtube": {"googlevideo.com"},
	}
	if err := a.UpdateService(t.Context(), "home"); err != nil {
		t.Fatal(err)
	}
	want := []DomainGroup{
		{Name: "tropa_x_1", Domains: []string{"x.ai", "www.ai", "googlevideo.com"}},
		{Name: "tropa_grok_1", Domains: []string{"grok.com", "example.co.uk"}},
	}
	if !slices.EqualFunc(r.addedDNS, want, func(a, b DomainGroup) bool {
		return a.Name == b.Name && slices.Equal(a.Domains, b.Domains)
	}) {
		t.Fatalf("got groups %v, want %v", r.addedDNS, want)
	}
	if c.lookups != 1 || !slices.Equal(c.queries[Domain], []string{"x", "grok", "youtube"}) {
		t.Fatalf("got %d lookups with queries %v, want one ordered domain batch", c.lookups, c.queries)
	}
}

func TestUpdateServiceCombinesFiles(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "")
	writeServicesFiles(t, a, "services: {alpha: {types: [domain]}, beta: {types: [domain]}}", "services: {gamma: {types: [domain]}}")
	c.domainLists = map[string][]string{
		"alpha": {"shared.example.com"},
		"beta":  {"example.net"},
		"gamma": {"another.example.com", "example.org"},
	}
	if err := a.UpdateService(t.Context(), "home"); err != nil {
		t.Fatal(err)
	}
	want := []DomainGroup{
		{Name: "tropa_alpha_1", Domains: []string{"example.com"}},
		{Name: "tropa_beta_1", Domains: []string{"example.net"}},
		{Name: "tropa_gamma_1", Domains: []string{"example.org"}},
	}
	if !slices.EqualFunc(r.addedDNS, want, func(a, b DomainGroup) bool {
		return a.Name == b.Name && slices.Equal(a.Domains, b.Domains)
	}) {
		t.Fatalf("got groups %v, want %v", r.addedDNS, want)
	}
	if c.lookups != 1 || !slices.Equal(c.queries[Domain], []string{"alpha", "beta", "gamma"}) {
		t.Fatalf("got %d lookups with queries %v, want one ordered domain batch", c.lookups, c.queries)
	}
}

func TestUpdateServiceFileErrorsBeforeRouter(t *testing.T) {
	for _, tc := range []struct{ name, extra, want string }{
		{name: "missing", want: "extra.yaml"},
		{name: "malformed", extra: "services: [", want: "invalid YAML"},
		{name: "duplicate", extra: "services: {alpha: {types: [cidr]}}", want: `duplicate service "alpha"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, c, opens := serviceSetup(t, "")
			writeServicesFiles(t, a, "services: {alpha: {types: [domain]}}", tc.extra)
			err := a.UpdateService(t.Context(), "home")
			if err == nil || !strings.Contains(err.Error(), "extra.yaml") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q for extra.yaml", err, tc.want)
			}
			if c.lookups != 0 || *opens != 0 {
				t.Fatalf("got %d catalog lookups and %d router opens, want none", c.lookups, *opens)
			}
		})
	}
}

func writeServicesFiles(t *testing.T, a *App, first, extra string) {
	t.Helper()
	path := testServicesPath(t, a)
	config := strings.Replace(twoRouters, "services-path: services.yaml", "services-path: [services.yaml, extra.yaml]", 1)
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "config.yaml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(first), 0600); err != nil {
		t.Fatal(err)
	}
	if extra != "" {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "extra.yaml"), []byte(extra), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpdateSkipsCoveredRoutes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		second []string
		want   []netip.Prefix
	}{
		{
			name:   "keep neighbors and drop covered routes in either order",
			second: []string{"192.168.3.0/24", "192.168.3.55/32", "192.168.3.7/24", "192.168.5.128/25"},
			want: []netip.Prefix{
				netip.MustParsePrefix("192.168.5.0/25"),
				netip.MustParsePrefix("192.168.3.0/24"),
				netip.MustParsePrefix("192.168.5.128/25"),
			},
		},
		{
			name:   "explicit default covers all IPv4",
			second: []string{"0.0.0.0/0"},
			want:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, r, c, _ := serviceSetup(t, "")
			path := testServicesPath(t, a)
			if err := os.WriteFile(path, []byte("services: {a: {types: [cidr]}, b: {types: [cidr]}}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			c.cidrLists = map[string][]string{"a": {"192.168.3.0/26", "192.168.5.0/25"}, "b": tc.second}
			if err := a.UpdateService(t.Context(), "home"); err != nil {
				t.Fatal(err)
			}
			if r.verified == nil || !slices.Equal(r.verified.Routes, tc.want) {
				t.Fatalf("verified %v, want routes %v", r.verified, tc.want)
			}
		})
	}
}

func TestPrepareServiceSources(t *testing.T) {
	a, _, c, _ := serviceSetup(t, "")
	path := testServicesPath(t, a)
	data := `services:
  first:
    types: [domain]
    sources: [v2fly, direct]
    direct: {domain: [api.example.org]}
  mixed:
    types: [domain, cidr]
    direct:
      domain: [example.org, cdn.example.net]
      cidr: [192.0.2.7/24, 198.51.100.0/24]
  fallback:
    types: [domain, cidr]
    direct: {domain: [example.test], cidr: [198.18.0.0/15]}
  manual:
    types: [domain, cidr]
    sources: [direct]
    direct:
      domain: [www.example.com.]
      cidr: [203.0.113.7/32]
  both:
    types: [domain, cidr]
    sources: [iplist, v2fly]
  iplist:
    types: [domain]
    sources: [iplist]
  redundant:
    types: [domain]
    sources: [all, direct]
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	c.domainLists = map[string][]string{
		"mixed": {"example.org", "example.net"}, "both": {"example.edu"},
	}
	c.cidrLists = map[string][]string{
		"mixed": {"192.0.2.0/24", "192.0.2.7/32", "198.51.100.0/26"}, "both": {"203.0.113.0/24"},
	}
	got, err := a.prepare(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	wantGroups := []DomainGroup{
		{Name: "tropa_first_1", Domains: []string{"example.org"}},
		{Name: "tropa_mixed_1", Domains: []string{"example.net"}},
		{Name: "tropa_fallback_1", Domains: []string{"example.test"}},
		{Name: "tropa_manual_1", Domains: []string{"example.com"}},
		{Name: "tropa_both_1", Domains: []string{"example.edu"}},
	}
	if !slices.EqualFunc(got.groups, wantGroups, func(a, b DomainGroup) bool {
		return a.Name == b.Name && slices.Equal(a.Domains, b.Domains)
	}) {
		t.Fatalf("got groups %v, want %v", got.groups, wantGroups)
	}
	wantRoutes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("203.0.113.0/24")}
	if !slices.Equal(got.routes, wantRoutes) {
		t.Fatalf("got routes %v, want %v", got.routes, wantRoutes)
	}
	if !slices.Equal(c.queriesBySource[settings.SourceV2Fly][Domain], []string{"first"}) ||
		!slices.Equal(c.queriesBySource[settings.SourceIPList][Domain], []string{"iplist"}) ||
		!slices.Equal(c.queriesBySource[settings.SourceAll][Domain], []string{"mixed", "fallback", "both", "redundant"}) ||
		!slices.Equal(c.queries[CIDR], []string{"mixed", "fallback", "both"}) || c.lookups != 4 {
		t.Fatalf("unexpected queries: %v", c.queriesBySource)
	}
}

func TestPrepareDeduplicatesInternationalizedDomainsAcrossSources(t *testing.T) {
	a, _, c, _ := serviceSetup(t, "")
	c.domainLists = map[string][]string{"example": {"api.bücher.example"}}
	path := testServicesPath(t, a)
	data := `services: {example: {types: [domain], direct: {domain: [xn--bcher-kva.example]}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := a.prepare(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.groups) != 1 || !slices.Equal(plan.groups[0].Domains, []string{"xn--bcher-kva.example"}) {
		t.Fatalf("expected one canonical domain, got %v", plan.groups)
	}
}

func TestPrepareDirectIgnoresUnselectedTypes(t *testing.T) {
	a, _, c, opens := serviceSetup(t, "")
	c.err = errors.New("catalog unavailable")
	data := `services: {manual: {types: [domain], sources: [direct], direct: {cidr: [not-a-cidr]}}}`
	if err := os.WriteFile(testServicesPath(t, a), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateService(t.Context(), "home"); err != nil || *opens != 0 || c.lookups != 0 {
		t.Fatalf("got router opens %d, lookups %d, error %v; want an empty plan", *opens, c.lookups, err)
	}
}

func TestUpdateServiceSourceErrorsBeforeRouter(t *testing.T) {
	for _, tc := range []struct {
		name, config, want string
		lookupErr          error
	}{
		{name: "domain", config: `{types: [domain], sources: [direct], direct: {domain: ['https://example.org']}}`, want: "invalid direct domain"},
		{name: "CIDR", config: `{types: [cidr], sources: [direct], direct: {cidr: ['2001:db8::/32']}}`, want: "invalid IPv4 CIDR"},
		{name: "catalog", config: `{types: [domain], direct: {domain: [example.org]}}`, want: "missing snapshot", lookupErr: errors.New("missing snapshot")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, c, opens := serviceSetup(t, "")
			c.err = tc.lookupErr
			if err := os.WriteFile(testServicesPath(t, a), []byte("services: {example: "+tc.config+"}"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := a.UpdateService(t.Context(), "home"); err == nil || !strings.Contains(err.Error(), tc.want) || *opens != 0 {
				t.Fatalf("got router opens %d, error %v; want %q without router access", *opens, err, tc.want)
			}
		})
	}
}

func TestUpdateLeavesEmptyTypesUntouched(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		domains, routes, calls []string
	}{
		{name: "empty CIDR", domains: []string{"example.com"}, calls: []string{"delete DNS Wireguard1", "add DNS Wireguard1", "save"}},
		{name: "empty domains", routes: []string{"198.51.100.0/24"}, calls: []string{"delete routes Wireguard1", "add routes Wireguard1", "save"}},
		{name: "no usable entries", domains: []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, r, c, opens := serviceSetup(t, "domain, cidr")
			c.records[Domain], c.records[CIDR] = tc.domains, tc.routes
			if err := a.UpdateService(t.Context(), "home"); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.calls, tc.calls) || (len(tc.calls) == 0 && *opens != 0) {
				t.Fatalf("opens=%d, mutations=%v", *opens, r.calls)
			}
		})
	}
}

func TestUpdateBoundaries(t *testing.T) {
	a, r, c, _ := serviceSetup(t, "domain, cidr")
	c.records[Domain] = []string{"", "d0.com", "api.d0.com"}
	for i := range 301 {
		c.records[Domain] = append(c.records[Domain], fmt.Sprintf("d%d.com", i))
	}
	c.records[CIDR] = nil
	for i := range 1025 {
		c.records[CIDR] = append(c.records[CIDR], fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	if err := a.UpdateService(t.Context(), "home"); err != nil {
		t.Fatal(err)
	}
	if len(r.addedDNS) != 2 || r.addedDNS[0].Name != "tropa_youtube_1" || r.addedDNS[1].Name != "tropa_youtube_2" || len(r.addedDNS[0].Domains) != 300 || len(r.addedDNS[1].Domains) != 1 || !slices.Equal(r.batchSizes, []int{1024, 1}) {
		t.Fatalf("wrong shape: %d groups, batches %v", len(r.addedDNS), r.batchSizes)
	}
}

func TestUpdateRejectsForeignNameCollision(t *testing.T) {
	a, r, _, _ := serviceSetup(t, "domain")
	r.bindings = append(r.bindings, DNSBinding{"tropa_youtube_1", "Wireguard1"}, DNSBinding{"tropa_youtube_1", "Wireguard2"})
	if err := a.UpdateService(t.Context(), "home"); err == nil || len(r.calls) != 0 {
		t.Fatalf("shared collision: err=%v calls=%v", err, r.calls)
	}
}

func TestUpdateFailsBeforeAnyMutation(t *testing.T) {
	for _, name := range []string{"missing snapshot", "invalid final CIDR", "absent interface"} {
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
			}
			err := a.UpdateService(t.Context(), "home")
			if err == nil || len(r.calls) != 0 {
				t.Fatalf("err=%v calls=%v", err, r.calls)
			}
		})
	}
}

func TestUpdateOnlyRequestedType(t *testing.T) {
	for _, kind := range []string{"domain", "cidr"} {
		t.Run(kind, func(t *testing.T) {
			a, r, _, _ := serviceSetup(t, kind)
			if err := a.UpdateService(t.Context(), "home"); err != nil {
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
			err := a.DeleteInterfaceData(t.Context(), "home", tc.kind)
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

func testServicesPath(t *testing.T, a *App) string {
	t.Helper()
	exe, err := a.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(filepath.Dir(exe), "services.yaml")
}

func TestUpdateRepoOnlySyncs(t *testing.T) {
	c := &serviceCatalog{}
	a := &App{
		Catalog: c,
		Executable: func() (string, error) {
			t.Fatal("updateRepo looked up a router config")
			return "", nil
		},
		Open: func(settings.Router) (Router, error) {
			t.Fatal("updateRepo opened a router")
			return nil, nil
		},
	}
	if err := a.UpdateRepo(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.syncs != 1 {
		t.Fatalf("syncs: %d", c.syncs)
	}
}
