package planner

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
)

func load(t *testing.T, body string) *authz.Run {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := authz.Open(t.Context(), p, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Cancel)
	return r
}

const body = `version: 1
project: {name: p, environment: e}
scope:
  domains: [b.example.com, a.example.com]
  exclude_domains: [old.example.com]
  cidrs: [93.184.216.0/28, 10.0.0.0/30]
  exclude_cidrs: [93.184.216.8/29]
assessment: {activity: baseline, network: public, modules: [tls, dns, email, http]}
`

func TestPlanCoversScopeAndNothingElse(t *testing.T) {
	s := load(t, body)
	// Changing a copy of the settings cannot widen the plan.
	c := s.Settings()
	c.Scope.Domains = append(c.Scope.Domains, "evil.example.net")
	c.Assessment.Modules = append(c.Assessment.Modules, "nmap")
	p := Build(s)

	var targets []string
	for _, check := range p.Checks {
		if !slices.Contains(targets, check.Target) {
			targets = append(targets, check.Target)
		}
		if !s.AllowsName(check.Target) {
			t.Errorf("check for out-of-scope target %q", check.Target)
		}
	}
	slices.Sort(targets)
	if !slices.Equal(targets, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("targets %v", targets)
	}
	ids := map[string]bool{}
	for _, check := range p.Checks {
		ids[check.ID] = check.Mandatory
	}
	want := map[string]bool{
		"dns.resolution": true, "dns.zone": false, "dns.caa": false, "dns.dnssec": false,
		"email.mx": false, "email.spf": false, "email.dmarc": false, "email.dkim": false,
		"tls.certificate": true, "tls.protocols": true, "http.response": true,
	}
	if len(ids) != len(want) || len(p.Checks) != 2*len(want) {
		t.Fatalf("checks %v", ids)
	}
	for id, mandatory := range want {
		if got, ok := ids[id]; !ok || got != mandatory {
			t.Errorf("%s: planned=%v mandatory=%v", id, ok, got)
		}
	}
}

func TestPlanBlockers(t *testing.T) {
	s := load(t, body)
	all := strings.Join(Build(s).Blockers, "\n")
	for _, want := range []string{
		"10.0.0.0/30", "no checks are defined for address ranges",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("blockers lack %q:\n%s", want, all)
		}
	}
	// The guard falls back to the system resolver, so nothing is blocked.
	if strings.Contains(all, "resolver") {
		t.Errorf("a missing resolver is not a blocker:\n%s", all)
	}
}

func TestPlanHonoursModules(t *testing.T) {
	s := load(t, strings.Replace(body, "[tls, dns, email, http]", "[dns]", 1))
	for _, check := range Build(s).Checks {
		if check.Module != "dns" {
			t.Errorf("unselected module planned: %+v", check)
		}
	}
}

func TestPlanForNoRunOrAnEndedRunIsEmpty(t *testing.T) {
	ended := load(t, body)
	ended.Cancel()
	for _, r := range []*authz.Run{nil, ended} {
		if p := Build(r); len(p.Checks) != 0 || len(p.Blockers) == 0 {
			t.Fatalf("%+v", p)
		}
	}
}

func TestBuildConcurrentCancelNeverProducesHalfPlan(t *testing.T) {
	// Deterministic check: ending the run between Domains() and CIDRs().
	r := load(t, body)
	old := beforeCIDRs
	t.Cleanup(func() { beforeCIDRs = old })
	beforeCIDRs = r.Cancel
	p := Build(r)
	beforeCIDRs = old
	if len(p.Checks) != 0 || !slices.Contains(p.Blockers, "no authorized run: nothing is planned") {
		t.Fatalf("ended mid-Build: checks=%d blockers=%v", len(p.Checks), p.Blockers)
	}

	// Concurrent stress check.
	for range 50 {
		r := load(t, body)
		start := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			<-start
			r.Cancel()
		}()
		close(start)
		p := Build(r)
		<-done

		if len(p.Checks) == 0 {
			if !slices.Contains(p.Blockers, "no authorized run: nothing is planned") {
				t.Fatalf("empty plan missing no-authorized-run blocker: %+v", p)
			}
			continue
		}
		if len(p.Checks) != 22 || !slices.Contains(p.Blockers, "no checks are defined for address ranges yet: 10.0.0.0/30") {
			t.Fatalf("half-populated plan: checks=%d blockers=%v", len(p.Checks), p.Blockers)
		}
	}
}

// P1: the planner reports as blocked every public-run range in which any address
// is one the guard would refuse, not only private and loopback space.
func TestPlanBlocksEveryRangeTheGuardWouldRefuse(t *testing.T) {
	// a public range may be no larger than /24 or /120 (config), so these are whole blocks or parts of them
	refused := []string{"192.0.2.0/29", "198.18.0.0/29", "198.19.255.248/29", "192.0.0.0/29", "168.63.129.16/29", "2001:db8::/125", "2002::/125", "64:ff9b::/125", "2606:4700::5efe:a00:0/125", "2606:4700::200:5efe:a00:0/125"}
	clean := []string{"93.184.216.0/29", "2606:4700::/125", "2606:4700::5efd:a00:0/125"}
	var quoted []string
	for _, r := range append(append([]string{}, refused...), clean...) {
		quoted = append(quoted, `"`+r+`"`)
	}
	cfg := strings.Replace(body, "cidrs: [93.184.216.0/28, 10.0.0.0/30]", "cidrs: ["+strings.Join(quoted, ", ")+"]", 1)
	cfg = strings.Replace(cfg, "exclude_cidrs: [93.184.216.8/29]", "exclude_cidrs: []", 1)
	cfg = strings.Replace(cfg, "network: public,", "network: public, max_targets: 1000,", 1)
	all := strings.Join(Build(load(t, cfg)).Blockers, "\n")
	const msg = "private or special-use range on a public run would be blocked: "
	for _, r := range refused {
		if !strings.Contains(all, msg+r) {
			t.Errorf("no blocker for %s:\n%s", r, all)
		}
	}
	for _, r := range clean {
		if strings.Contains(all, msg+r) {
			t.Errorf("a clean range is blocked: %s", r)
		}
	}
}

// D-M2-1: exactly these, in this order, each once, and the same every time.
func TestCatalogueIsTheApprovedElevenInOrder(t *testing.T) {
	want := []string{"dns.resolution", "dns.zone", "dns.caa", "dns.dnssec", "email.mx", "email.spf", "email.dmarc",
		"email.dkim", "tls.certificate", "tls.protocols", "http.response"}
	var got []string
	for _, c := range Catalogue() {
		got = append(got, c.ID)
		if module, _, _ := strings.Cut(c.ID, "."); module != c.Module || !slices.Contains(allModules, c.Module) || c.Target != "" {
			t.Errorf("inconsistent entry %+v", c)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	Catalogue()[0].ID = "changed"
	if Catalogue()[0].ID != want[0] {
		t.Error("the catalogue can be changed from outside")
	}
	run := load(t, body)
	first := Build(run).Checks
	var planned []string
	for _, c := range first {
		planned = append(planned, c.Target+" "+c.ID)
	}
	if !slices.Equal(first, Build(run).Checks) || len(planned) != 22 || !strings.HasSuffix(planned[0], " dns.resolution") ||
		!strings.HasSuffix(planned[10], " http.response") {
		t.Fatalf("%v", planned)
	}
}

func TestPassivePlanAndCatalogue(t *testing.T) {
	pBody := `version: 1
project: {name: p, environment: e}
scope: {domains: [b.example.com, a.example.com]}
assessment: {activity: passive, network: provider, modules: [discovery]}
passive: {providers: [shodan, subfinder]}
`
	run := load(t, pBody)
	if len(Unselected(run)) != 0 {
		t.Fatalf("unexpected unselected passive modules: %v", Unselected(run))
	}
	got := Build(run)
	if len(got.Checks) != 4 {
		t.Fatalf("got %d passive checks, want 4: %+v", len(got.Checks), got.Checks)
	}
	want := []string{
		"b.example.com discovery.shodan",
		"b.example.com discovery.subfinder",
		"a.example.com discovery.shodan",
		"a.example.com discovery.subfinder",
	}
	for i, c := range got.Checks {
		if c.Target+" "+c.ID != want[i] || c.Mandatory {
			t.Fatalf("check %d = %+v, want %s optional", i, c, want[i])
		}
	}
	if len(PassiveCatalogue()) != 4 {
		t.Fatalf("unexpected passive catalogue len %d", len(PassiveCatalogue()))
	}
}

func TestActiveAndRepoPlanAndCatalogues(t *testing.T) {
	if len(ActiveCatalogue()) != 4 || len(RepoCatalogue()) != 1 {
		t.Fatalf("unexpected M4 catalogue sizes: active=%d repo=%d", len(ActiveCatalogue()), len(RepoCatalogue()))
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	docBytes := []byte("approval doc")
	sum := sha256.Sum256(docBytes)
	if err := os.WriteFile(filepath.Join(dir, "doc.pdf"), docBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(dir, "src")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	repoCfg := filepath.Join(dir, "repo.yaml")
	if err := os.WriteFile(repoCfg, []byte(`version: 1
project: {name: r, environment: e}
scope: {repositories: [./src]}
assessment: {activity: repository, network: offline, modules: [repo-secrets]}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	rRun, err := authz.Open(t.Context(), repoCfg, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rRun.Cancel)
	rPlan := Build(rRun)
	if len(rPlan.Checks) != 1 || rPlan.Checks[0].ID != "repo.secrets" || rPlan.Checks[0].Target != repoDir {
		t.Fatalf("unexpected repo plan: %+v", rPlan)
	}

	grants := `version: 1
grants:
  - id: G-ACT
    activity: active
    network: public
    assets: [api.example.com]
    cidrs: [93.184.216.0/24]
    ports: [443]
    activities: [port-scan-tcp-connect]
    verification_token: tokentokentokentoken123
    not_before: ` + now.Add(-time.Hour).Format("2006-01-02T15:04:05Z") + `
    not_after: ` + now.Add(24*time.Hour).Format("2006-01-02T15:04:05Z") + `
    approved_by: "secops"
    reference: "T-1"
    document: doc.pdf
    document_sha256: ` + hex.EncodeToString(sum[:]) + `
    provider_terms_acknowledged: true
`
	if err := os.WriteFile(filepath.Join(dir, "grants.yaml"), []byte(grants), 0o600); err != nil {
		t.Fatal(err)
	}
	actCfg := filepath.Join(dir, "act.yaml")
	if err := os.WriteFile(actCfg, []byte(`version: 1
project: {name: a, environment: e}
scope: {domains: [api.example.com]}
assessment: {activity: active, network: public, modules: [port-scan]}
authorization: {grants_file: grants.yaml, grant_id: G-ACT}
dns: {resolver: "192.0.2.1:53"}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	aRun, err := authz.Open(t.Context(), actCfg, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(aRun.Cancel)
	aPlan := Build(aRun)
	if len(aPlan.Checks) != 1 || aPlan.Checks[0].ID != "active.port-scan" || len(aPlan.Blockers) != 1 {
		t.Fatalf("unexpected active plan: %+v", aPlan)
	}
	if len(Unselected(aRun)) != 3 {
		t.Fatalf("unexpected active unselected count %d: %v", len(Unselected(aRun)), Unselected(aRun))
	}
}
