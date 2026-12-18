package engine

import (
	"context"
	"net/netip"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

// evidence is what the guard saw complete, by member and outcome.
type evidence map[string]string

func (e evidence) of(_ netguard.Handle, member string) (string, bool) {
	o, ok := e[member]
	return o, ok
}

// run grades one check against a scope, with the guard's evidence given.
func run(t *testing.T, checkID string, scope *Scope, seen evidence, c saysExactly, population ...netip.Addr) findings.Check {
	t.Helper()
	s, _ := supervisor(map[string]Check{checkID: c})
	s.Expect = func(planner.Check) *Scope { return scope }
	s.observed = seen.of
	s.population = func(netguard.Handle) ([]netip.Addr, bool) { return population, len(population) > 0 }
	got, err := s.Run(context.Background(), planned(checkID))
	if err != nil {
		t.Fatal(err)
	}
	return got.Checks[0]
}

// IG-M2-P9-H01: the guard's record of what completed, not the check's word.
func TestOnlyTheGuardsEvidenceVerifiesAClaim(t *testing.T) {
	two := []string{"dns:app.example.com:A", "dns:app.example.com:AAAA"}
	pass := Result{State: findings.Pass, Observations: seen(two...)}
	for name, c := range map[string]struct {
		seen         evidence
		verified     func(string) bool
		state        findings.State
		completeness string
		status       string
	}{
		"both completed":    {evidence{two[0]: "answer", two[1]: "nodata"}, nil, findings.Pass, "complete", "observed"},
		"absence completed": {evidence{two[0]: "nxdomain", two[1]: "nxdomain"}, nil, findings.Pass, "complete", "observed"},
		"one completed":     {evidence{two[0]: "answer"}, nil, findings.Unknown, "partial", "reported"},
		"none completed":    {evidence{}, nil, findings.Unknown, "partial", "reported"},
		"another member":    {evidence{"dns:other.example.com:A": "answer", "dns:other.example.com:AAAA": "answer"}, nil, findings.Unknown, "partial", "reported"},
		// F0: local validation cannot stand in for what only the guard can have seen
		"local inputs, nothing seen": {evidence{}, func(string) bool { return true }, findings.Unknown, "partial", "reported"},
	} {
		got := run(t, "dns.resolution", &Scope{Expected: two, Verified: c.verified}, c.seen, saysExactly{r: pass})
		if got.State != c.state || got.Completeness != c.completeness || got.Observations[0].Status != c.status && got.Observations[1].Status != c.status {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestEndpointCoverageNeedsAKnownPopulation(t *testing.T) {
	all := evidence{"tls:192.0.2.1": "verified"}
	claim := Result{State: findings.Pass, Observations: seen("tls:192.0.2.1")}
	for name, c := range map[string]struct {
		scope *Scope
		seen  evidence
		want  string
	}{
		"known, every member observed":   {&Scope{Expected: []string{"tls:192.0.2.1"}, PopulationKnown: true}, all, "all"},
		"empty untested, unknown":        {&Scope{Expected: []string{"tls:192.0.2.1"}}, all, "unverified"},
		"known, but sampled":             {&Scope{Expected: []string{"tls:192.0.2.1"}, Untested: []string{"tls:192.0.2.2"}, Sampling: "first-four-addresses", PopulationKnown: true}, all, "sampled"},
		"known, sampling with none left": {&Scope{Expected: []string{"tls:192.0.2.1"}, Sampling: "first-four-addresses", PopulationKnown: true}, all, "sampled"},
		"known, not completed":           {&Scope{Expected: []string{"tls:192.0.2.1"}, PopulationKnown: true}, evidence{}, "unverified"},
	} {
		got := run(t, "tls.certificate", c.scope, c.seen, saysExactly{r: claim}, netip.MustParseAddr("192.0.2.1"))
		if got.EndpointCoverage != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Absence that justifies "not applicable" must have been observed, by the guard.
func TestNonApplicabilityThatRestsOnAnObservation(t *testing.T) {
	zone := []string{"dns:app.example.com:NS", "dns:app.example.com:SOA"}
	na := saysExactly{r: Result{State: findings.NotApplicable, Reason: "no_zone_data_at_name"}}
	for name, c := range map[string]struct {
		scope *Scope
		seen  evidence
		want  findings.State
	}{
		"both absent":         {&Scope{NotApplicable: "no_zone_data_at_name", NotApplicableBasis: zone}, evidence{zone[0]: "nodata", zone[1]: "nodata"}, findings.NotApplicable},
		"name does not exist": {&Scope{NotApplicable: "no_zone_data_at_name", NotApplicableBasis: zone}, evidence{zone[0]: "nxdomain", zone[1]: "nxdomain"}, findings.NotApplicable},
		"one failed":          {&Scope{NotApplicable: "no_zone_data_at_name", NotApplicableBasis: zone}, evidence{zone[0]: "nodata"}, findings.Error},
		"none completed":      {&Scope{NotApplicable: "no_zone_data_at_name", NotApplicableBasis: zone}, evidence{}, findings.Error},
		"data was there":      {&Scope{NotApplicable: "no_zone_data_at_name", NotApplicableBasis: zone}, evidence{zone[0]: "answer", zone[1]: "nodata"}, findings.Error},
		"no basis named":      {&Scope{NotApplicable: "no_zone_data_at_name"}, evidence{zone[0]: "nodata", zone[1]: "nodata"}, findings.Error},
	} {
		if got := run(t, "dns.zone", c.scope, c.seen, na); got.State != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// a reason that needs no observation takes none
	asset := saysExactly{r: Result{State: findings.NotApplicable, Reason: "asset_kind"}}
	if got := run(t, "dns.zone", &Scope{NotApplicable: "asset_kind", NotApplicableBasis: zone}, evidence{zone[0]: "nodata", zone[1]: "nodata"}, asset); got.State != findings.Error {
		t.Errorf("a basis for a reason that needs none: %+v", got)
	}
	if got := run(t, "dns.zone", &Scope{NotApplicable: "asset_kind"}, nil, asset); got.State != findings.NotApplicable {
		t.Errorf("%+v", got)
	}
}

func netip4(s string) netip.Addr { return netip.MustParseAddr(s) }
