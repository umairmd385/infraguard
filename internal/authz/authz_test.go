package authz

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/hostname"
)

var start = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// fakeClock moves wall and monotonic time independently.
type fakeClock struct {
	mu      sync.Mutex
	wall    time.Time
	mono    time.Duration
	tick    chan time.Time
	waiting []time.Duration
}

func newClock() *fakeClock { return &fakeClock{wall: start, tick: make(chan time.Time)} }

func (c *fakeClock) Wall() time.Time     { c.mu.Lock(); defer c.mu.Unlock(); return c.wall }
func (c *fakeClock) Mono() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.mono }
func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting = append(c.waiting, d)
	return c.tick
}
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall, c.mono = c.wall.Add(d), c.mono+d
}
func (c *fakeClock) skew(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
}

type fixture struct {
	t                           testing.TB
	dir, config, grants, doc    string
	configBody, grantsBody, txt string
}

func (f *fixture) write(path, body string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func grantRecord(id, assets, cidrs, digest string) string {
	return `  - id: ` + id + `
    activity: baseline
    network: private
    assets: ` + assets + `
    cidrs: ` + cidrs + `
    activities: [private-baseline]
    not_before: 2026-12-10T12:00:00Z
    not_after: 2026-12-10T13:00:00Z
    approved_by: Name
    reference: T-1
    document: approvals/a.txt
    document_sha256: ` + digest + "\n"
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "approvals")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f := &fixture{
		t: t, dir: dir,
		config: filepath.Join(dir, "c.yaml"), grants: filepath.Join(dir, "grants.yaml"),
		doc: filepath.Join(dir, "approvals", "a.txt"), txt: "approved: yes\n",
	}
	f.configBody = `version: 1
project: {name: p, environment: e}
scope:
  domains: [app.corp.example]
  cidrs: [10.1.0.0/28]
  exclude_cidrs: [10.1.0.8/29]
  exclude_domains: [old.corp.example]
assessment: {activity: baseline, network: private, modules: [dns, tls]}
authorization: {grants_file: grants.yaml, grant_id: GR-1}
`
	f.grantsBody = "version: 1\ngrants:\n" +
		grantRecord("GR-1", "[app.corp.example]", "[10.1.0.0/24]", sum(f.txt))
	f.flush()
	return f
}

func (f *fixture) flush() {
	f.write(f.config, f.configBody)
	f.write(f.grants, f.grantsBody)
	f.write(f.doc, f.txt)
}

func (f *fixture) change(target *string, old, new string) {
	f.t.Helper()
	if !strings.Contains(*target, old) {
		f.t.Fatal("test setup: " + old)
	}
	*target = strings.Replace(*target, old, new, 1)
	f.flush()
}

func (f *fixture) open(c Clock) (*Run, error) { return Open(f.t.Context(), f.config, c) }

func (f *fixture) mustOpen(c Clock) *Run {
	f.t.Helper()
	r, err := f.open(c)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(r.Cancel)
	return r
}

func kind(t *testing.T, err error) config.Kind {
	t.Helper()
	var e *config.Error
	if err == nil {
		return config.OK
	}
	if !errors.As(err, &e) {
		t.Fatalf("untyped error: %v", err)
	}
	return e.Kind
}

func TestAuthorizePrivateBaseline(t *testing.T) {
	f := newFixture(t)
	s := f.mustOpen(newClock())
	if s.GrantID() != "GR-1" || s.Network() != "private" || s.Activity() != "baseline" ||
		!slices.Equal(s.Domains(), []string{"app.corp.example"}) || len(s.RunID()) != 32 {
		t.Fatalf("snapshot %+v", s)
	}
	end, ok := s.NotAfter()
	if !ok || !end.Equal(start.Add(time.Hour)) {
		t.Fatalf("not after %v %v", end, ok)
	}
	d := s.Digests()
	if d["config"] != sum(f.configBody) || d["grants"] != sum(f.grantsBody) || d["document"] != sum(f.txt) {
		t.Fatalf("digests %v", d)
	}
}

func TestPublicBaselineNeedsNoGrantAndHasNoExpiry(t *testing.T) {
	f := newFixture(t)
	f.change(&f.configBody, "network: private", "network: public")
	f.change(&f.configBody, "authorization: {grants_file: grants.yaml, grant_id: GR-1}\n", "")
	s := f.mustOpen(newClock())
	if _, ok := s.NotAfter(); ok || s.GrantID() != "" || len(s.Digests()) != 1 {
		t.Fatalf("snapshot %+v", s)
	}
}

func TestAuthorizationRefusals(t *testing.T) { // AT-01, AT-02
	two := func(f *fixture, assets, cidrs string) {
		// A broader, unselected grant must not widen the selected one.
		f.grantsBody += grantRecord("GR-2", assets, cidrs, sum(f.txt))
		f.flush()
	}
	for name, c := range map[string]struct {
		mutate func(f *fixture)
		clock  time.Duration
		want   config.Kind
	}{
		"missing grants file": {func(f *fixture) { must(t, os.Remove(f.grants)) }, 0, config.Unauthorized},
		"unsafe grants file":  {func(f *fixture) { must(t, os.Chmod(f.grants, 0o660)) }, 0, config.Unauthorized},
		"invalid grants file": {func(f *fixture) { f.change(&f.grantsBody, "reference: T-1", "reference: T-1\n    extra: 1") }, 0, config.Invalid},
		"duplicate records": {func(f *fixture) {
			two(f, "[app.corp.example]", "[10.1.0.0/24]")
			f.change(&f.grantsBody, "GR-2", "GR-1")
		}, 0, config.Invalid},
		"unknown id":          {func(f *fixture) { f.change(&f.configBody, "grant_id: GR-1", "grant_id: GR-9") }, 0, config.Unauthorized},
		"revoked":             {func(f *fixture) { f.change(&f.grantsBody, "reference: T-1", "reference: T-1\n    revoked: true") }, 0, config.Unauthorized},
		"not yet valid":       {func(f *fixture) {}, -time.Second, config.Unauthorized},
		"expired at boundary": {func(f *fixture) {}, time.Hour, config.Unauthorized},
		"long expired":        {func(f *fixture) {}, 48 * time.Hour, config.Unauthorized},
		"domain not granted":  {func(f *fixture) { f.change(&f.configBody, "[app.corp.example]", "[db.corp.example]") }, 0, config.Unauthorized},
		"cidr wider":          {func(f *fixture) { f.change(&f.grantsBody, "10.1.0.0/24", "10.1.0.0/29") }, 0, config.Unauthorized},
		"cidr across two": {func(f *fixture) {
			f.change(&f.grantsBody, "[10.1.0.0/24]", "[10.1.0.0/29, 10.1.0.8/29]")
		}, 0, config.Unauthorized},
		"only other grant covers": {func(f *fixture) {
			f.change(&f.grantsBody, "[app.corp.example]", "[x.corp.example]")
			two(f, "[app.corp.example]", "[10.1.0.0/24]")
		}, 0, config.Unauthorized},
		"wrong activity": {func(f *fixture) {
			f.grantsBody = strings.NewReplacer("activity: baseline", "activity: active",
				"activities: [private-baseline]", "activities: [port-scan-tcp-connect]\n    ports: [443]").Replace(f.grantsBody)
			f.flush()
		}, 0, config.Unauthorized},
		"missing document":  {func(f *fixture) { must(t, os.Remove(f.doc)) }, 0, config.Unauthorized},
		"modified document": {func(f *fixture) { f.txt = "approved: no!\n"; f.write(f.doc, f.txt) }, 0, config.Unauthorized},
		"document symlink": {func(f *fixture) {
			other := filepath.Join(f.dir, "other")
			f.write(other, f.txt)
			must(t, os.Remove(f.doc))
			must(t, os.Symlink(other, f.doc))
		}, 0, config.Unauthorized},
		"document too large": {func(f *fixture) { f.write(f.doc, strings.Repeat("a", 10<<20+1)) }, 0, config.Unauthorized},
		"untrusted grant directory": {func(f *fixture) {
			must(t, os.Chmod(filepath.Join(f.dir, "approvals"), 0o770))
		}, 0, config.Unauthorized},
	} {
		f := newFixture(t)
		c.mutate(f)
		clock := newClock()
		clock.advance(c.clock)
		s, err := f.open(clock)
		if got := kind(t, err); got != c.want || s != nil {
			t.Errorf("%s: kind %v (%v), want %v", name, got, err, c.want)
		}
	}
}

func TestBoundaryStartIsValid(t *testing.T) {
	c := newClock()
	newFixture(t).mustOpen(c) // exactly not_before
	c.advance(time.Hour - time.Second)
	newFixture(t).mustOpen(c)
}

func TestOnlyBaselineAndPassiveCanBeAuthorized(t *testing.T) {
	f := newFixture(t)
	cfg, err := config.Load(f.config)
	must(t, err)
	for _, activity := range []string{"cloud", "internal", ""} {
		c := *cfg
		c.Assessment.Activity = activity
		if _, err := authorize(&c, start); kind(t, err) != config.Unauthorized {
			t.Errorf("%q: %v", activity, err)
		}
	}
	// Active without grant, or requesting ungranted activity, is unauthorized (M4 grant activity tests).
	activeNoGrant := *cfg
	activeNoGrant.Assessment.Activity = "active"
	activeNoGrant.Assessment.Network = "public"
	activeNoGrant.Assessment.Modules = []string{"port-scan"}
	activeNoGrant.Authorization = config.Authorization{}
	if _, err := authorize(&activeNoGrant, start); kind(t, err) != config.Unauthorized {
		t.Errorf("active without grant: %v", err)
	}
	// Passive without provider consent is unauthorized (H03).
	passiveNoProv := *cfg
	passiveNoProv.Assessment.Activity = "passive"
	passiveNoProv.Assessment.Network = "provider"
	passiveNoProv.Assessment.Modules = []string{"discovery"}
	if _, err := authorize(&passiveNoProv, start); kind(t, err) != config.Unauthorized {
		t.Errorf("passive without providers: %v", err)
	}
	// Passive with special-use suffix is unauthorized (R04).
	passiveLocal := passiveNoProv
	passiveLocal.Passive.Providers = []string{"shodan"}
	passiveLocal.Scope.Domains = []string{"db.local"}
	if _, err := authorize(&passiveLocal, start); kind(t, err) != config.Unauthorized {
		t.Errorf("passive .local domain: %v", err)
	}
	// Passive with explicit consent and normal domain succeeds.
	passiveOK := passiveNoProv
	passiveOK.Passive.Providers = []string{"shodan", "subfinder"}
	s, err := authorize(&passiveOK, start)
	if err != nil {
		t.Fatalf("valid passive authorize failed: %v", err)
	}
	if s.activity != "passive" || s.network != "provider" {
		t.Fatalf("unexpected snapshot: %s %s", s.activity, s.network)
	}
	if _, err := authorize(&config.Config{}, start); err == nil {
		t.Error("a config that was not loaded from a file was authorized")
	}
}

func TestScopeIsExactAndExclusionsWin(t *testing.T) { // AT-04
	s := newFixture(t).mustOpen(newClock())
	for name, want := range map[string]bool{
		"app.corp.example": true, "APP.Corp.Example.": true,
		"www.app.corp.example": false, "corp.example": false, "old.corp.example": false,
		"app.corp.example.evil.test": false, "xapp.corp.example": false,
		"discovered.corp.example": false, "": false, "10.1.0.1": false,
	} {
		if got := s.AllowsName(name); got != want {
			t.Errorf("AllowsName(%q) = %v", name, got)
		}
	}
	for addr, want := range map[string]bool{
		"10.1.0.1": true, "10.1.0.7": true, "::ffff:10.1.0.1": true,
		"10.1.0.8": false, "10.1.0.15": false, "10.1.0.16": false, "10.2.0.1": false,
	} {
		if got := s.AllowsAddressTarget(netip.MustParseAddr(addr)); got != want {
			t.Errorf("AllowsAddressTarget(%s) = %v", addr, got)
		}
	}
	// Resolved destinations: inside the grant, never excluded or blocked.
	for addr, want := range map[string]bool{
		"10.1.0.200": true, "10.1.0.9": false, "10.2.0.1": false, "93.184.216.34": false,
		"127.0.0.1": false, "100.100.100.200": false,
	} {
		if got := s.ScopePermitsDestination(netip.MustParseAddr(addr)); got != want {
			t.Errorf("destination %s = %v", addr, got)
		}
	}
}

func TestPublicDestinationsRefusePrivateAndExcluded(t *testing.T) {
	f := newFixture(t)
	f.change(&f.configBody, "network: private", "network: public")
	f.change(&f.configBody, "authorization: {grants_file: grants.yaml, grant_id: GR-1}\n", "")
	f.change(&f.configBody, "[10.1.0.8/29]", "[93.184.216.0/28]")
	s := f.mustOpen(newClock())
	for addr, want := range map[string]bool{
		"93.184.216.34": true, "93.184.216.1": false, "10.1.0.1": false, "127.0.0.1": false,
		"169.254.169.254": false, "168.63.129.16": false, "fe80::1": false, "fd00::1": false,
	} {
		if got := s.ScopePermitsDestination(netip.MustParseAddr(addr)); got != want {
			t.Errorf("destination %s = %v", addr, got)
		}
	}
}

func TestZeroAndNilRunsDenyEverything(t *testing.T) {
	for _, r := range []*Run{nil, {}} {
		if r.AllowsName("app.corp.example") || r.AllowsAddressTarget(netip.MustParseAddr("10.1.0.1")) ||
			r.ScopePermitsDestination(netip.MustParseAddr("93.184.216.34")) || len(r.Domains()) != 0 ||
			r.Check() == nil || r.Context().Err() == nil || r.RunID() != "" {
			t.Errorf("%v allows something", r)
		}
		r.Cancel()
		r.Watch()
		_ = r.Settings()
	}
}

func TestSnapshotCannotBeMutated(t *testing.T) {
	f := newFixture(t)
	s := f.mustOpen(newClock())
	// Nothing returned by a run reaches back into it (M1B-B01).
	cfg := s.Settings()
	cfg.Scope.Domains[0] = "evil.test"
	cfg.Scope.CIDRs[0] = netip.MustParsePrefix("0.0.0.0/0")
	cfg.Scope.ExcludeCIDRs[0] = netip.MustParsePrefix("192.0.2.0/24")
	cfg.Scope.ExcludeDomains[0] = "app.corp.example"
	cfg.Assessment.Modules[0] = "http"
	cfg.Assessment.Activity, cfg.Assessment.Network = "active", "public"
	cfg.Assessment.MaxTargets, cfg.Assessment.RunTimeout = 1000, 100*time.Hour
	cfg.Authorization.GrantID = "GR-9"
	cfg.Resolver = netip.MustParseAddrPort("192.0.2.1:53")
	cfg.Source = config.Source{Path: "/tmp/other", Digest: "forged"}
	again := s.Settings()
	if again.Scope.Domains[0] != "app.corp.example" || again.Assessment.Network != "private" ||
		again.Assessment.Activity != "baseline" || again.Authorization.GrantID != "GR-1" ||
		again.Assessment.MaxTargets != 100 || again.Resolver.IsValid() ||
		again.Source.Digest != sum(f.configBody) || s.Network() != "private" || s.GrantID() != "GR-1" {
		t.Fatalf("settings were mutated: %+v", again)
	}
	s.Domains()[0] = "evil.test"
	s.CIDRs()[0] = netip.MustParsePrefix("0.0.0.0/0")
	s.Activities()[0] = "everything"
	s.Modules()[0] = "http"
	s.Digests()["config"] = "x"
	if s.AllowsName("evil.test") || !s.AllowsName("app.corp.example") ||
		s.AllowsAddressTarget(netip.MustParseAddr("10.1.0.9")) ||
		s.AllowsAddressTarget(netip.MustParseAddr("8.8.8.8")) ||
		s.Activities()[0] != "private-baseline" || s.Modules()[0] != "dns" || s.Digests()["config"] == "x" {
		t.Fatal("snapshot was mutated")
	}
	must(t, s.Check())
}

func TestInventoryHasNoEffect(t *testing.T) { // N36
	f := newFixture(t)
	f.write(filepath.Join(f.dir, "inventory.yaml"),
		"assets:\n  - {name: new.corp.example, state: authorized}\n  - {name: app.corp.example, state: revoked}\n")
	c := newClock()
	g := f.mustOpen(c)
	if g.AllowsName("new.corp.example") || !g.AllowsName("app.corp.example") {
		t.Fatal("inventory changed authorization")
	}
	f.write(filepath.Join(f.dir, "inventory.yaml"), "assets: []\n")
	if err := g.Check(); err != nil {
		t.Fatalf("inventory edit cancelled the run: %v", err)
	}
	// An exclusion in configuration does take effect, and cancels.
	f.change(&f.configBody, "exclude_domains: [old.corp.example]", "exclude_domains: [app.corp.example.other]")
	if err := g.Check(); !errors.Is(err, ErrChanged) {
		t.Fatalf("config edit: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A blocked endpoint must not pass inside an IPv6 transition form.
func TestTransitionFormsAreNeverDestinations(t *testing.T) {
	f := newFixture(t)
	f.change(&f.configBody, "network: private", "network: public")
	f.change(&f.configBody, "authorization: {grants_file: grants.yaml, grant_id: GR-1}\n", "")
	s := f.mustOpen(newClock())
	for _, addr := range []string{
		"64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", "2002:a9fe:a9fe::1",
		"2001:0:4136:e378::1", "::ffff:0:169.254.169.254", "2606:4700::5efe:a9fe:a9fe",
	} {
		if s.ScopePermitsDestination(netip.MustParseAddr(addr)) {
			t.Errorf("%s permitted", addr)
		}
	}
	if !s.ScopePermitsDestination(netip.MustParseAddr("2606:4700::1111")) {
		t.Error("ordinary global IPv6 refused")
	}
}

func FuzzAllowsName(f *testing.F) {
	for _, s := range []string{"app.corp.example", "APP.CORP.EXAMPLE.", "ａpp.corp.example", "a.app.corp.example"} {
		f.Add(s)
	}
	s := &snapshot{runID: "x", domains: []string{"app.corp.example"}}
	f.Fuzz(func(t *testing.T, name string) {
		if s.allowsName(name) {
			if got, err := hostname.Canonical(name); err != nil || got != "app.corp.example" {
				t.Fatalf("%q allowed but canonicalises to %q", name, got)
			}
		}
	})
}

// Configuration loading already rejects a name that is both included and
// excluded; Authorize must still let the exclusion win on its own.
func TestAuthorizeAppliesExclusionsItself(t *testing.T) {
	f := newFixture(t)
	cfg, err := config.Load(f.config)
	must(t, err)
	cfg.Scope.ExcludeDomains = []string{"app.corp.example"}
	s, err := authorize(cfg, start)
	must(t, err)
	if len(s.domains) != 0 || s.allowsName("app.corp.example") {
		t.Fatalf("excluded name kept: %v", s.domains)
	}
	cfg.Scope.CIDRs = nil
	if _, err := authorize(cfg, start); kind(t, err) != config.Unauthorized {
		t.Fatalf("empty scope: %v", err)
	}
}

// The window rule itself, without the final re-check that also enforces it.
func TestAuthorizeWindowBoundaries(t *testing.T) {
	cfg, err := config.Load(newFixture(t).config)
	must(t, err)
	for at, want := range map[time.Time]config.Kind{
		start.Add(-time.Second):                config.Unauthorized,
		start:                                  config.OK,
		start.Add(time.Hour - time.Nanosecond): config.OK,
		start.Add(time.Hour):                   config.Unauthorized,
	} {
		if _, err := authorize(cfg, at); kind(t, err) != want {
			t.Errorf("at %s: %v", at, err)
		}
	}
}

func TestAuthorizeM7ToM9(t *testing.T) {
	f := newFixture(t)
	docSHA := sum(f.txt)
	grantDoc := `version: 1
grants:
  - id: G-CLOUD
    activity: cloud
    network: provider
    assets: ["123456789012"]
    activities: [aws-readonly-audit]
    not_before: "2026-12-10T12:00:00Z"
    not_after: "2026-12-10T13:00:00Z"
    approved_by: "sec"
    reference: "CHG-1"
    document: "approvals/a.txt"
    document_sha256: "` + docSHA + `"
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [prod-eks]
    activities: [k8s-readonly-audit]
    not_before: "2026-12-10T12:00:00Z"
    not_after: "2026-12-10T13:00:00Z"
    approved_by: "sec"
    reference: "CHG-2"
    document: "approvals/a.txt"
    document_sha256: "` + docSHA + `"
`
	f.write(f.grants, grantDoc)

	awsCfgPath := filepath.Join(f.dir, "aws.yaml")
	f.write(awsCfgPath, `version: 1
project: {name: aws-audit, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam, aws-s3]}
authorization: {grants_file: grants.yaml, grant_id: G-CLOUD}
`)
	cfg, err := config.Load(awsCfgPath)
	must(t, err)
	s, err := authorize(cfg, start)
	must(t, err)
	if len(s.accounts) != 1 || s.accounts[0] != "123456789012" {
		t.Fatalf("unexpected aws accounts: %v", s.accounts)
	}

	// Mismatched AWS account must fail grant authorization.
	cfgBadAcct := cfg.Clone()
	cfgBadAcct.Scope.Accounts = []string{"999999999999"}
	if _, err := authorize(&cfgBadAcct, start); kind(t, err) != config.Unauthorized {
		t.Fatalf("unlisted aws account: err=%v, want Unauthorized", err)
	}

	k8sCfgPath := filepath.Join(f.dir, "k8s.yaml")
	f.write(k8sCfgPath, `version: 1
project: {name: k8s-audit, environment: production}
scope: {clusters: [prod-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads, k8s-rbac]}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
`)
	kcfg, err := config.Load(k8sCfgPath)
	must(t, err)
	ks, err := authorize(kcfg, start)
	must(t, err)
	if len(ks.clusters) != 1 || ks.clusters[0] != "prod-eks" {
		t.Fatalf("unexpected k8s clusters: %v", ks.clusters)
	}

	hostCfgPath := filepath.Join(f.dir, "host.yaml")
	f.write(hostCfgPath, `version: 1
project: {name: host-audit, environment: production}
scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
`)
	hcfg, err := config.Load(hostCfgPath)
	must(t, err)
	hs, err := authorize(hcfg, start)
	must(t, err)
	if len(hs.hosts) != 1 || hs.hosts[0] != "prod-node-1" {
		t.Fatalf("unexpected hosts: %v", hs.hosts)
	}
}
