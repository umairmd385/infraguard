package planner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"example.invalid/infraguard/internal/authz"
	"example.invalid/infraguard/internal/config"
)

func load(t *testing.T, body string) (*config.Config, *authz.Snapshot) {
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
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	s, err := authz.Authorize(c, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	return c, s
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
	c, s := load(t, body)
	// Changing the configuration afterwards cannot widen the plan.
	c.Scope.Domains = append(c.Scope.Domains, "evil.example.net")
	c.Assessment.Modules = append(c.Assessment.Modules, "nmap")
	p := Build(c, s)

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
		"dns.resolution": true, "email.records": false, "tls.certificate": true,
		"tls.protocols": true, "http.response": true,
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
	c, s := load(t, body)
	all := strings.Join(Build(c, s).Blockers, "\n")
	for _, want := range []string{
		"cannot execute", "10.0.0.0/30", "no checks are defined for address ranges", "resolver",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("blockers lack %q:\n%s", want, all)
		}
	}
}

func TestPlanHonoursModules(t *testing.T) {
	c, s := load(t, strings.Replace(body, "[tls, dns, email, http]", "[dns]", 1))
	for _, check := range Build(c, s).Checks {
		if check.Module != "dns" {
			t.Errorf("unselected module planned: %+v", check)
		}
	}
}

func TestPlanForNoSnapshotIsEmpty(t *testing.T) {
	c, _ := load(t, body)
	if p := Build(c, nil); len(p.Checks) != 0 || len(p.Blockers) == 0 {
		t.Fatalf("%+v", p)
	}
}
