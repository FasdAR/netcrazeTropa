# Tropa Router Service CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Go CLI that selects one Netcraze/Keenetic router and updates or deletes its VPN interface's DNS groups and static routes.

**Architecture:** Cobra commands call an application service with replaceable router and catalog dependencies. Only the router adapter imports `gokeenapi`; only the catalog adapter imports Cedra. Configuration, saved selection, and router mutations are separate and testable without a physical router.

**Tech Stack:** Go 1.26+, Cobra v1.10.1, yaml/v3 v3.0.4, Cedra v0.0.1, gokeenapi v1.7.2, standard `testing`/`httptest`, golangci-lint v2.

**Spec:** [Approved design](../specs/2026-12-14-router-service-cli-design.md); [original requirements](../../tech_spec.md). The approved design supersedes the original DNS deletion prefix restriction.

## Global Constraints

- Exact command names: `init`, `info`, `updateRepo`, `updateService`, `deleteInterfaceData`.
- `init <config.yaml> --router <name>` is the only command accepting `--router`; success records one active router. No automatic changes to a second router, VPN creation, or background updates.
- At most 300 domains per group (`tropa_<service>_<n>`); at most 1024 routes per logical import batch. Adapter-specific RCI request limits are separate.
- Replace domains first, CIDR second. For each requested type, delete existing DNS groups bound to the selected interface or static routes on it regardless of record owner; never affect other interfaces or unbound groups. Unknown/missing/empty requested data fails before mutations. No implicit catalog update, rollback, or partial success claim.
- Progress on stderr, command results on stdout. Credentials/session data never in saved selection, logs, flags, or examples. HTTPS certificate verification stays on.
- Production code is idiomatic Go; test command flows and lint before claiming completion. No live-router writes during verification.

## File Map

- `main.go`, `internal/cli/root.go`: process entry point and Cobra commands. `main.go` wires concrete dependencies only.
- `internal/settings/config.go`, `state.go`: strict YAML/selection persistence. `internal/settings/*_test.go`: parsing and state tests.
- `internal/app/router.go`, `app.go`, `service.go`: router port and models, active selection and read workflows, mutation planning and execution. `internal/app/*_test.go`: workflow tests and fakes.
- `internal/catalog/cedra.go`: offline lookup and explicit sync. `internal/catalog/cedra_test.go`: local snapshot fixtures and missing-data behavior.
- `internal/keenetic/client.go`, `dns.go`, `routes.go`: gokeenapi session and reads, DNS operations, static route operations. `internal/keenetic/client_test.go`: HTTP protocol tests, including two independent endpoints.
- `go.mod`, `go.sum`, `.gitignore`, `.golangci.yml`, `README.md`, `examples/{config,services}.yaml`: module, reproducible checks, and safe examples.

## Review Focus

1. New DNS group name already used elsewhere: fail the whole update before deletion, rather than move the foreign group (Task 2).
2. The same DNS object is referenced by both the selected and a foreign interface: delete only the selected binding, not the shared object (Task 3).
3. A saved router is removed from YAML: error rather than use the first entry (Task 1).
4. An invalid final CIDR follows hundreds of valid records: do not begin any mutation (Task 2).
5. A successful HTTP exchange contains an RCI command error: report partial failure and stop rather than issue more mutations (Task 3).

---

### Task 1: Configure and select one router; implement `init` and `info` against a fake

**Files:** `go.mod`, `go.sum`, `.gitignore`, `internal/settings/{config,state,config_test,state_test}.go`, `internal/app/{router,app,app_test}.go`, `internal/cli/{root,root_test}.go`.

**Produces:**

- `settings.Router{Name, URL, Login, Password, InterfaceID, ServicesPath string; Update bool}`, `settings.Selection{ConfigPath, RouterName string}`, `settings.LoadRouter(path, name string) (Router, error)`, `settings.LoadServices(path string) (map[string][]string, error)`, `settings.StateFile{Path string}` with `Load() (Selection, error)` and `Save(Selection) error`.
- `app.RouterInfo{Name, NDMS string; InterfaceIDs []string}`, `app.DNSBinding{Name, InterfaceID string}`, `app.DomainGroup{Name string; Domains []string}`, `app.OpenRouter func(settings.Router) (Router, error)`.
- `app.Router`: `Info(context.Context) (RouterInfo, error)`, `DNSBindings(context.Context) ([]DNSBinding, error)`, `DeleteDNS(context.Context, string, []string) error`, `AddDNS(context.Context, string, []DomainGroup) error`, `StaticRoutes(context.Context, string) ([]netip.Prefix, error)`, `DeleteRoutes(context.Context, string, []netip.Prefix) error`, `AddRoutes(context.Context, string, []netip.Prefix) error`, `Save(context.Context) error`. A DNS group without a binding appears with empty `InterfaceID`. A multiply bound group appears once per binding. `DeleteDNS` must keep a shared object when removing a single binding. The route adapter may reread raw static rows to preserve host/network deletion semantics.
- `app.App{State app.State, Open app.OpenRouter, Progress io.Writer}`; `State` has the two `StateFile` methods. Task 2 adds the `Catalog app.Catalog` field. `(*App).Init(ctx context.Context, path, routerName string) (RouterInfo, error)` and `(*App).Info(ctx context.Context) (RouterInfo, error)`.
- `cli.NewRoot(a *app.App, out, errOut io.Writer) *cobra.Command`.

- [ ] Write `TestLoadRouterDoesNotFallBack`, `TestServicesPathRelativeToConfig`, `TestStateRoundTripOmitsCredentials`, `TestInitSwitchPreservesSelectionOnFailure`, and `TestInfoOnlyUsesActiveRouter`. Assert that selecting unknown `removed` in a config containing `home` returns an error, a relative `./services.yaml` resolves beside the original config, persistence contains only the absolute path and active name, a failed `office` connection preserves `home`, and subsequent `info` calls only `home` and displays `Wireguard1`. CLI test `TestInitRequiresRouterEvenForSingleEntry` expects an error and zero opens without `--router`.
- [ ] Initialize the local Git repo if still absent, and create `go.mod` (`github.com/FasdAR/netcrazeTropa`, Go 1.26) with Cobra and YAML pins; run `go test ./internal/...` and confirm failure due to missing implementation, not toolchain/dependency errors.
- [ ] Implement the interfaces above. Decode YAML with known fields, reject duplicate router names and unknown service kinds, validate router URL/interface and names, resolve paths against the config directory. Save selection atomically via same-directory temp file and private permissions. `init` calls `Info` before committing a selection; all later router commands resolve the saved name again without fallback. `info` sorts IDs for stable output. Never probe unselected routers.
- [ ] Run `go test ./internal/...`; expect all tests to pass. Commit Task 1 and track the approved spec and plan with the repository.

### Task 2: Plan updates and delete selected interface data against fakes

**Files:** `internal/app/{app,service,service_test}.go`, `internal/cli/{root,root_test}.go`.

**Consumes:** Task 1 router port, settings and Cobra constructor. **Produces:** `app.Kind` constants `Domain = "domain"`, `CIDR = "cidr"`; `app.Catalog` with `Sync(context.Context) error` and `Lookup(service string, kind Kind) ([]string, error)`; `(*App).UpdateRepo(context.Context) error`, `(*App).UpdateService(context.Context) error`, `(*App).DeleteInterfaceData(context.Context, Kind) error`.

- [ ] Write fake-based tests. `TestUpdateServiceOrderAndScope` asserts mutation sequence `delete DNS → add DNS → delete routes → add routes → save`, with only `Wireguard1` records deleted and `Sync` never called. `TestUpdateBoundaries` uses 301 distinct domains and 1025 distinct IPv4 prefixes, asserting domain groups `[300, 1]` named `tropa_youtube_1`, `tropa_youtube_2`, and route batches `[1024, 1]`. `TestUpdateRejectsForeignNameCollision` detects foreign `tropa_youtube_1` with zero mutations. `TestUpdateFailsBeforeAnyMutation` covers missing snapshots, empty requested results, final malformed CIDR, absent interface, and `update: false` (last case skips successfully). `TestUpdateOnlyRequestedType` asserts domain-only leaves routes and CIDR-only leaves DNS. `TestDeleteInterfaceData` covers both modes, no records (no save), failure (no next stage), no read of missing `services.yaml`, no Cedra calls, no other interface. `TestDeleteFlags` asserts neither/both flags and `--router` fail before opening, and either flag succeeds. `TestUpdateRepoOnlySyncs` asserts one sync and zero opens after selection.
- [ ] Run `go test ./internal/app ./internal/cli`; expect failures for missing methods/commands or missing behavior.
- [ ] Implement declared methods and Cobra bindings. Read complete additions, validate all domains and CIDRs, sort services for stable names, mask/deduplicate routes, prepare selected-interface deletion lists and preflight name collisions before mutation. For a shared DNS object, remove only the target binding; if a planned new group would reuse its foreign-bound name, fail preflight. Reuse scoped lookup/deletion logic in update and delete. Start a progress message before catalog sync, router communication and each deletion/addition/save phase. Stop on first mutation failure; wrap it with an explicit partial-change warning and do not finish with a success line.
- [ ] Run `go test ./internal/app ./internal/cli`; expect PASS. Commit Task 2.

### Task 3: Implement the gokeenapi router adapter

**Files:** `internal/keenetic/{client,dns,routes,client_test}.go`, `go.mod`, `go.sum`.

**Consumes:** `app.Router`, `app.RouterInfo`, `app.DomainGroup`, `app.DNSBinding`, `settings.Router`. **Produces:** `keenetic.Open(settings.Router) (app.Router, error)`; exactly one connection identity per process.

- [ ] Write tests with `httptest.Server` and subprocess test invocations for independent library state. `TestInfoAuthenticated` checks a challenge/login session, reported NDMS and sorted canonical interface IDs. `TestDNSDeletesTargetBindingButKeepsSharedObject` observes no object deletion for a shared group, no foreign DNS request, and deletion of the unshared target binding and object. `TestStaticRoutesOnlySelectedInterface` uses target host and network rows plus foreign and dynamic fixtures; assert host/network deletion matches target static rows and never a foreign or dynamic entry. `TestCommandErrorStopsMutation` uses a successful HTTP response with an error in the RCI reply and expects an error with no following add/save. Add a check that stdout/stderr omit a deliberately recognizable test password/cookie on auth failure.
- [ ] Pin `github.com/noksa/gokeenapi v1.7.2`; run `go test ./internal/keenetic`; expect failure because adapter operations are missing.
- [ ] Implement `Open` and the `app.Router` methods. Use `gokeenrestapi.Common` for authenticated/context-aware RCI requests; set `config.Cfg` only on initial connection setup and refuse a different connection identity in the same process. Use `/rci` version/interface reads and DNS object/binding reads to scope every mutation. Prefer context-aware `ExecutePostParseContext` for typed operations rather than higher-level helpers that write their own progress, save during deletion, or may rebind a foreign DNS group. Translate only validated interface, group, domain and route values; use legacy `ip route` IPv4 semantics and fail closed for an unsupported route shape before issuing a delete. Preserve raw host/network forms when deleting. Batch command lists up to the pinned adapter limit (100); inspect both transport failure and each RCI command result. Fail on malformed/ambiguous replies rather than interpreting them as empty data. Use the same safe session for `Save`; leave success/failure orchestration to `app`.
- [ ] Run `go test ./internal/keenetic`; expect PASS, with no physical-router calls. Commit Task 3.

### Task 4: Connect Cedra and ship the CLI

**Files:** `internal/catalog/{cedra,cedra_test}.go`, `main.go`, `main_test.go`, `README.md`, `examples/{config,services}.yaml`, `.golangci.yml`, `go.mod`, `go.sum`, `.gitignore`.

**Consumes:** application, Cobra, settings and router adapter interfaces. **Produces:** `catalog.Open(dir string) (app.Catalog, error)` and `go build -o tropa .`.

- [ ] Write `TestLookupUsesLocalSnapshots`, `TestMissingSnapshotsRemainAnError`, and `TestCIDRCompatibility`: use isolated fixture directories, check exact domains for a fixture service, an error for missing snapshots, and IPv4 prefixes only (`cedra.CIDR4`, matching the old importer). The existing app `TestUpdateRepoOnlySyncs` covers user-driven refresh. Add `TestRouterSwitchAcrossInvocations` in `main_test.go`: run the binary with isolated config/cache directories and independent `home`/`office` test endpoints, `init --router home`, then `init --router office`, then `info`; assert `info` shows the office router and never requests the home endpoint during that invocation. Don't require internet for tests.
- [ ] Pin `github.com/FasdAR/cedra v0.0.1`; run `go test ./internal/catalog` and confirm it fails for missing adapter implementation.
- [ ] Implement `catalog.Open` with `cedra.Open(cedra.Options{Dir: dir})`, `SourceAll`, and `Domains`/`CIDR4`; wrap `Sync` and preserve underlying errors. In `main.go` use `os.UserConfigDir()` under `tropa` for selection and `os.UserCacheDir()` under `tropa` for snapshots; make catalog opening lazy so `info`/deletion remain independent of it. Wire router factory, CLI streams, signal context, and nonzero error exit. Document all commands, active router selection, `update: false`, IPv4 compatibility, destructive scope, partial-failure semantics, and a credential-free example. Configure golangci-lint v2 and ignore local builds and real config.
- [ ] Verify `go mod tidy`, `go test ./...`, `go vet ./...`, `golangci-lint run`, `go build -o tropa .`, and `./tropa --help`. Expect zero exits and five requested commands listed in help. Review Git diff for credentials and unrelated files; commit Task 4. Do not execute mutations against a real router.
