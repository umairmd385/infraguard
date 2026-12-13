package engine

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"example.invalid/infraguard/internal/findings"
	"example.invalid/infraguard/internal/netguard"
	"example.invalid/infraguard/internal/planner"
)

func addrs(a ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range a {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// IG-M2-F0-H01: a population claim is checked against the guard's own list.
func TestAPopulationClaimIsCheckedAgainstTheGuard(t *testing.T) {
	complete := func(ms ...string) *Scope { return &Scope{Expected: ms, PopulationKnown: true} }
	evid := evidence{"tls:192.0.2.1": "verified", "tls:192.0.2.2": "verified", "tls:2001:db8::1": "verified",
		"tls:192.0.2.1:1.2": "accepted", "tls:192.0.2.1:1.3": "accepted"}
	for name, c := range map[string]struct {
		scope      *Scope
		population []netip.Addr
		known      bool
		want       string
	}{
		"the guard lists exactly these":       {complete("tls:192.0.2.1", "tls:192.0.2.2"), addrs("192.0.2.1", "192.0.2.2"), true, "all"},
		"an address family of IPv6":           {complete("tls:2001:db8::1"), addrs("2001:db8::1"), true, "all"},
		"several members of one endpoint":     {complete("tls:192.0.2.1:1.2", "tls:192.0.2.1:1.3"), addrs("192.0.2.1"), true, "all"},
		"the guard does not know":             {complete("tls:192.0.2.1"), nil, false, "unverified"},
		"an endpoint left out":                {complete("tls:192.0.2.1"), addrs("192.0.2.1", "192.0.2.2"), true, "unverified"},
		"a member the guard never listed":     {complete("tls:192.0.2.1", "tls:192.0.2.2"), addrs("192.0.2.1"), true, "unverified"},
		"a member that names no endpoint":     {complete("tls:192.0.2.1", "config:x"), addrs("192.0.2.1"), true, "unverified"},
		"a member that is not an address":     {complete("tls:not-an-address"), addrs("192.0.2.1"), true, "unverified"},
		"nothing asserted":                    {&Scope{Expected: []string{"tls:192.0.2.1"}}, addrs("192.0.2.1"), true, "unverified"},
		"another endpoint, as many":           {complete("tls:192.0.2.2"), addrs("192.0.2.1"), true, "unverified"},
		"a list the guard does not vouch for": {complete("tls:192.0.2.1"), addrs("192.0.2.1"), false, "unverified"},
	} {
		s, _ := supervisor(map[string]Check{"tls.certificate": saysExactly{r: Result{State: findings.Pass, Observations: seen(c.scope.Expected...)}}})
		s.Expect = func(planner.Check) *Scope { return c.scope }
		s.observed = evid.of
		s.population = func(netguard.Handle) ([]netip.Addr, bool) { return c.population, c.known }
		got, err := s.Run(context.Background(), planned("tls.certificate"))
		if err != nil || got.Checks[0].EndpointCoverage != c.want {
			t.Errorf("%s: %v %+v", name, err, got.Checks[0])
		}
	}
}

// Validated local input and a network observation are different kinds of
// evidence: the first can never stand in for the second.
func TestLocalVerificationCannotSupportANetworkMember(t *testing.T) {
	local := func(string) bool { return true }
	for name, c := range map[string]struct {
		member string
		want   string
	}{
		"a query":     {"dns:app.example.com:A", "partial"},
		"a handshake": {"tls:192.0.2.1", "partial"},
		"a request":   {"http:192.0.2.1", "partial"},
		"a local one": {"config:dkim-selectors", "complete"},
	} {
		got := run(t, "email.dkim", &Scope{Expected: []string{c.member}, Verified: local}, evidence{}, saysExactly{r: Result{State: findings.Pass, Observations: seen(c.member)}})
		if got.Completeness != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// and evidence is the handle's own: another handle's is not consulted
	other := evidence{"dns:other.example.com:A": "answer"}
	if got := run(t, "dns.resolution", &Scope{Expected: []string{"dns:app.example.com:A"}}, other, saysExactly{r: Result{State: findings.Pass, Observations: seen("dns:app.example.com:A")}}); got.Completeness != "partial" {
		t.Errorf("an unrelated operation supported a result: %+v", got)
	}
}

// IG-M2-F0-M01: what a check returns while its authority holds is accepted,
// including between its own deadline and the hard one; nothing after.
func TestResultsAroundTheCheckDeadline(t *testing.T) {
	one := []findings.Finding{found(t, id, "app.example.com", "k")}
	// F1: a finding returned in the window names the guard evidence it rests on
	fail := Result{State: findings.Fail, Findings: one, Observations: seen("a"), Support: map[string][]string{one[0].Fingerprint: {"a"}}}
	for name, c := range map[string]struct {
		returns string // before the soft deadline, between, or after the hard one
		result  Result
		state   findings.State
		reason  string
		kept    int
		partial bool
	}{
		"in time":                 {"early", fail, findings.Fail, "", 1, false},
		"between the two":         {"between", fail, findings.Fail, "timeout", 1, true},
		"between, no finding":     {"between", Result{State: findings.Pass, Observations: seen("a")}, findings.Error, "timeout", 0, false},
		"between, unknown":        {"between", Result{State: findings.Unknown, Observations: seen("a")}, findings.Error, "timeout", 0, false},
		"after the hard deadline": {"after", fail, findings.Error, "timeout", 0, false},
	} {
		s, _ := supervisor(map[string]Check{id: fake(func(ctx context.Context, _ string) (Result, error) {
			switch c.returns {
			case "between":
				<-ctx.Done() // its own deadline: the soft one
			case "after":
				time.Sleep(300 * time.Millisecond) // ignores it
			}
			return c.result, nil
		})})
		s.CheckTimeout = 200 * time.Millisecond
		s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}, Verified: nil} }
		s.observed = evidence{"a": "answer"}.of
		s.observedAt = func(netguard.Handle, string) (time.Time, bool) { return time.Now().Add(-time.Hour), true }
		got, err := s.Run(context.Background(), planned(id))
		ch := got.Checks[0]
		if err != nil || ch.State != c.state || ch.Reason != c.reason || len(got.Findings) != c.kept || (ch.Completeness == "partial") != c.partial {
			t.Errorf("%s: %v %+v", name, err, ch)
		}
	}
}

// Run-level precedence is untouched: a run that ends takes everything.
func TestTheEndOfTheRunStillTakesPrecedenceOverALateResult(t *testing.T) {
	fail := Result{State: findings.Fail, Findings: []findings.Finding{found(t, id, "app.example.com", "k")}, Observations: seen("a")}
	s, g := supervisor(nil)
	ended := make(chan struct{})
	g.ended = ended
	s.CheckTimeout = 200 * time.Millisecond
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	s.observed = evidence{"a": "answer"}.of
	s.Checks = map[string]Check{id: fake(func(ctx context.Context, _ string) (Result, error) {
		<-ctx.Done()
		close(ended)
		return fail, nil
	})}
	got, _ := s.Run(context.Background(), planned(id))
	if got.Checks[0].State != findings.Error || got.Checks[0].Reason != "cancelled" || len(got.Findings) != 0 {
		t.Errorf("%+v", got.Checks[0])
	}
}

// IG-M2-F0-M02
func TestTheSupervisorTakesChecksFromOneSourceOnly(t *testing.T) {
	both, _ := supervisor(map[string]Check{id: fake(passing)})
	both.Registry = Registry{checks: map[string]Check{id: fake(passing)}}
	if _, err := both.Run(context.Background(), planned(id)); !errors.Is(err, ErrPlan) {
		t.Errorf("two sources: %v", err)
	}
	reg, _ := supervisor(nil)
	reg.Registry = Registry{checks: map[string]Check{id: fake(passing)}}
	got, err := reg.Run(context.Background(), planned(id))
	if err != nil || got.Checks[0].State != findings.Pass {
		t.Errorf("a registry: %v %+v", err, got.Checks)
	}
	none, _ := supervisor(nil)
	if got, err := none.Run(context.Background(), planned(id)); err != nil || got.Checks[0].Reason != "not_implemented" {
		t.Errorf("no source: %v %+v", err, got.Checks)
	}
}

// By the clock a result is past the hard deadline even before the timer acts: a
// finding it carries is then discarded too, not kept as a late partial one.
func TestAResultPastTheHardDeadlineByTheClockIsNotKept(t *testing.T) {
	fail := Result{State: findings.Fail, Findings: []findings.Finding{found(t, id, "app.example.com", "k")}, Observations: seen("a")}
	s, _ := supervisor(map[string]Check{id: fake(func(context.Context, string) (Result, error) { return fail, nil })})
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	s.observed = evidence{"a": "answer"}.of
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	got, err := s.Run(context.Background(), planned(id))
	if err != nil || got.Checks[0].State != findings.Error || got.Checks[0].Reason != "timeout" || len(got.Findings) != 0 {
		t.Errorf("%v %+v", err, got.Checks[0])
	}
}
