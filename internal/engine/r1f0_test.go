package engine

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"example.invalid/infraguard/internal/findings"
	"example.invalid/infraguard/internal/netguard"
	"example.invalid/infraguard/internal/planner"
)

// many findings for one check: more than a check may keep, so some are omitted.
func many(t *testing.T, checkID string, n int) []findings.Finding {
	t.Helper()
	var out []findings.Finding
	for i := range n {
		out = append(out, found(t, checkID, "app.example.com", fmt.Sprint("k", i)))
	}
	return out
}

// F0-R1-H01: the acceptance point is the commit of a result into the run's
// findings. Termination is read again there, and a result it rejects leaves
// nothing committed.
func TestTerminationBeforeTheAcceptancePointCommitsNothing(t *testing.T) {
	for name, c := range map[string]struct {
		terminate func(s *Supervisor, g *fakeGuard, end chan struct{}, cancel context.CancelFunc, skew *atomic.Int64)
		reason    string
	}{
		"the guard ends": {func(_ *Supervisor, _ *fakeGuard, end chan struct{}, _ context.CancelFunc, _ *atomic.Int64) {
			close(end)
		}, "cancelled"},
		"the run is cancelled": {func(_ *Supervisor, _ *fakeGuard, _ chan struct{}, cancel context.CancelFunc, _ *atomic.Int64) {
			cancel()
		}, "cancelled"},
		"the hard deadline passes": {func(_ *Supervisor, _ *fakeGuard, _ chan struct{}, _ context.CancelFunc, skew *atomic.Int64) {
			skew.Store(int64(2 * time.Hour))
		}, "timeout"},
		"the handle is refused": {nil, "refused"},
	} {
		var skew atomic.Int64
		ended := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		refused := &atomic.Bool{}
		s, g := supervisor(map[string]Check{id: fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.Fail, Findings: many(t, id, findings.MaxFindingsPerCheck+5), Observations: seen("a")}, nil
		})})
		g.ended = ended
		s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
		s.observed = evidence{"a": "answer"}.of
		s.now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
		s.handleErr = func(netguard.Handle) error {
			if refused.Load() {
				return netguard.ErrRefused
			}
			return nil
		}
		s.beforeCommit = func() {
			if c.terminate == nil {
				refused.Store(true)
				return
			}
			c.terminate(s, g, ended, cancel, &skew)
		}
		got, err := s.Run(ctx, planned(id))
		cancel()
		ch := got.Checks[0]
		if err != nil || ch.State != findings.Error || ch.Reason != c.reason || ch.Completeness != "" || len(ch.Observations) != 0 ||
			len(got.Findings) != 0 || got.Omitted.Findings != 0 {
			t.Errorf("%s: %v %+v findings=%d omitted=%+v", name, err, ch, len(got.Findings), got.Omitted)
		}
	}
}

// With nothing ending, the same result is committed: findings and omissions.
func TestAResultAcceptedAtThePointIsCommittedWhole(t *testing.T) {
	s, _ := supervisor(map[string]Check{id: fake(func(context.Context, string) (Result, error) {
		return Result{State: findings.Fail, Findings: many(t, id, findings.MaxFindingsPerCheck+5), Observations: seen("a")}, nil
	})})
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	s.observed = evidence{"a": "answer"}.of
	s.beforeCommit = func() {}
	got, err := s.Run(context.Background(), planned(id))
	if err != nil || got.Checks[0].State != findings.Fail || len(got.Findings) != findings.MaxFindingsPerCheck || got.Omitted.Findings != 5 {
		t.Errorf("%v %+v findings=%d omitted=%+v", err, got.Checks[0], len(got.Findings), got.Omitted)
	}
}

// What was accepted earlier stays when a later result is rejected.
func TestEarlierAcceptedFindingsSurviveALaterRejection(t *testing.T) {
	var calls atomic.Int32
	ended := make(chan struct{})
	mk := func(name string) Check {
		return fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.Fail, Findings: many(t, name, 2), Observations: seen("a")}, nil
		})
	}
	s, g := supervisor(map[string]Check{"first": mk("first"), "second": mk("second")})
	g.ended = ended
	s.Concurrency = 1
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	s.observed = evidence{"a": "answer"}.of
	s.beforeCommit = func() {
		if calls.Add(1) == 2 {
			close(ended) // the run ends as the second result is about to be accepted
		}
	}
	got, err := s.Run(context.Background(), planned("first", "second"))
	if err != nil || len(got.Findings) != 2 || got.Findings[0].CheckID != "first" || got.Omitted.Findings != 0 {
		t.Fatalf("%v %d findings %+v", err, len(got.Findings), got.Omitted)
	}
	if got.Checks[0].State != findings.Fail || got.Checks[1].State != findings.Error || got.Checks[1].Reason != "cancelled" {
		t.Errorf("%+v", got.Checks)
	}
}

// F0-R1-M02: evidence is for the conclusion it is evidence of.
func TestNonApplicabilityIsJustifiedByItsOwnEvidenceOnly(t *testing.T) {
	zone := []string{"dns:app.example.com:NS", "dns:app.example.com:SOA"}
	na := saysExactly{r: Result{State: findings.NotApplicable, Reason: "no_zone_data_at_name"}}
	absent := evidence{zone[0]: "nodata", zone[1]: "nodata", "dns:app.example.com:TXT": "nodata", "dns:other.example.com:NS": "nodata",
		"dns:other.example.com:SOA": "nodata"}
	for name, c := range map[string]struct {
		basis []string
		want  findings.State
	}{
		"the required observations":   {zone, findings.NotApplicable},
		"in another order":            {[]string{zone[1], zone[0]}, findings.NotApplicable},
		"an unrelated absence":        {[]string{"dns:app.example.com:TXT"}, findings.Error},
		"one required, one unrelated": {[]string{zone[0], "dns:app.example.com:TXT"}, findings.Error},
		"only one of the required":    {zone[:1], findings.Error},
		"the required, and one more":  {append(append([]string{}, zone...), "dns:app.example.com:TXT"), findings.Error},
		"another name's absence":      {[]string{"dns:other.example.com:NS", "dns:other.example.com:SOA"}, findings.Error},
		"one required member twice":   {[]string{zone[0], zone[0]}, findings.Error},
	} {
		got := run(t, "dns.zone", &Scope{NotApplicable: "no_zone_data_at_name", NotApplicableBasis: c.basis}, absent, na)
		if got.State != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A matching population is not a complete procedure: a required observation that
// was not made leaves the result incomplete and "all" unclaimed.
func TestAKnownPopulationDoesNotMakeAMissingObservationComplete(t *testing.T) {
	scope := &Scope{Expected: []string{"tls:192.0.2.1", "http:192.0.2.1"}, PopulationKnown: true}
	got := run(t, "http.response", scope, evidence{"tls:192.0.2.1": "verified"},
		saysExactly{r: Result{State: findings.Pass, Observations: seen("tls:192.0.2.1", "http:192.0.2.1")}}, netip4("192.0.2.1"))
	if got.Completeness != "partial" || got.EndpointCoverage == "all" || got.State == findings.Pass {
		t.Errorf("%+v", got)
	}
}

// The finalization window does not extend authorization: the check's deadlines are
// reckoned from before its handle exists, so they cannot end later than the
// handle's, however long issuing took.
func TestTheDeadlinesAreNotLaterThanTheHandles(t *testing.T) {
	s, g := supervisor(nil)
	g.slowIssue = true
	s.CheckTimeout = time.Second
	var soft time.Time
	s.Checks = map[string]Check{id: fake(func(ctx context.Context, _ string) (Result, error) {
		soft, _ = ctx.Deadline()
		return Result{State: findings.Unknown, Observations: seen("a")}, nil
	})}
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	if _, err := s.Run(context.Background(), planned(id)); err != nil {
		t.Fatal(err)
	}
	// the soft deadline is the hard one less a fifth; the hard one is at most the handle's
	if limit := g.handleDeadline.Add(s.CheckTimeout - s.CheckTimeout/5); !soft.Before(limit) {
		t.Errorf("the check's deadline %v is not before %v", soft, limit)
	}
}

// By the clock, once the handle's own deadline has passed no result is accepted,
// however long the handle took to issue.
func TestNoResultIsAcceptedPastTheHandlesDeadline(t *testing.T) {
	one := found(t, id, "app.example.com", "k")
	fail := Result{State: findings.Fail, Findings: []findings.Finding{one}, Observations: seen("a"), Support: map[string][]string{one.Fingerprint: {"a"}}}
	s, g := supervisor(map[string]Check{id: fake(func(context.Context, string) (Result, error) { return fail, nil })})
	s.observedAt = func(netguard.Handle, string) (time.Time, bool) { return time.Now().Add(-time.Hour), true } // supported, so only the deadline can refuse
	g.slowIssue = true
	s.CheckTimeout = time.Second
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	s.observed = evidence{"a": "answer"}.of
	s.now = func() time.Time { return g.handleDeadline.Add(s.CheckTimeout + time.Millisecond) }
	got, err := s.Run(context.Background(), planned(id))
	if err != nil || got.Checks[0].State != findings.Error || got.Checks[0].Reason != "timeout" || len(got.Findings) != 0 {
		t.Errorf("%v %+v", err, got.Checks[0])
	}
}
