package engine

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"example.invalid/infraguard/internal/findings"
	"example.invalid/infraguard/internal/netguard"
	"example.invalid/infraguard/internal/planner"
)

// IG-M2-P9-M01: a finding returned in the finalization window is kept only if it
// names guard evidence established before the soft deadline. The finding's own
// timestamps and the check's word about when are not consulted.

// stamped is the guard's evidence with the time it recorded each member.
type stamped map[string]time.Time

func (e stamped) at(_ netguard.Handle, member string) (time.Time, bool) {
	t, ok := e[member]
	return t, ok
}
func (e stamped) of(_ netguard.Handle, member string) (string, bool) {
	_, ok := e[member]
	return "answer", ok
}

// window runs one check that returns between its soft and hard deadlines.
func window(t *testing.T, ev stamped, res func(fs []findings.Finding) Result, n int, keys ...string) (findings.Check, Results) {
	t.Helper()
	var fs []findings.Finding
	for i := range n {
		fs = append(fs, found(t, id, "app.example.com", string(rune('a'+i))))
	}
	s, _ := supervisor(map[string]Check{id: fake(func(ctx context.Context, _ string) (Result, error) {
		<-ctx.Done() // its own, soft, deadline
		return res(fs), nil
	})})
	s.CheckTimeout = 300 * time.Millisecond
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	s.observed, s.observedAt = ev.of, ev.at
	got, err := s.Run(context.Background(), planned(id))
	if err != nil {
		t.Fatal(err)
	}
	return got.Checks[0], got
}

func supports(fs []findings.Finding, members ...[]string) map[string][]string {
	out := map[string][]string{}
	for i, f := range fs {
		if i < len(members) && members[i] != nil {
			out[f.Fingerprint] = members[i]
		}
	}
	return out
}

func TestWindowFindingsNeedGuardEvidenceFromBeforeTheSoftDeadline(t *testing.T) {
	long := time.Now().Add(-time.Hour) // established long before
	soon := time.Now().Add(time.Hour)  // established after any deadline
	fail := func(sup func([]findings.Finding) map[string][]string) func([]findings.Finding) Result {
		return func(fs []findings.Finding) Result {
			return Result{State: findings.Fail, Findings: fs, Observations: seen("a"), Support: sup(fs)}
		}
	}
	for name, c := range map[string]struct {
		ev      stamped
		sup     func([]findings.Finding) map[string][]string
		n       int
		state   findings.State
		kept    int
		omitted int
	}{
		"before the soft deadline":           {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{"m"}) }, 1, findings.Fail, 1, 0},
		"after the soft deadline":            {stamped{"m": soon}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{"m"}) }, 1, findings.Error, 0, 0},
		"no support named":                   {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return nil }, 1, findings.Error, 0, 0},
		"support the guard never saw":        {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{"other"}) }, 1, findings.Error, 0, 0},
		"one member unknown":                 {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{"m", "other"}) }, 1, findings.Error, 0, 0},
		"one member late":                    {stamped{"m": long, "n": soon}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{"m", "n"}) }, 1, findings.Error, 0, 0},
		"an empty list":                      {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{}) }, 1, findings.Error, 0, 0},
		"support for a finding not returned": {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return map[string][]string{"F-nothing": {"m"}} }, 1, findings.Error, 0, 0},
		"two, one supported":                 {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{"m"}, nil) }, 2, findings.Fail, 1, 1},
		"two, both supported":                {stamped{"m": long}, func(fs []findings.Finding) map[string][]string { return supports(fs, []string{"m"}, []string{"m"}) }, 2, findings.Fail, 2, 0},
	} {
		ch, got := window(t, c.ev, fail(c.sup), c.n)
		if ch.State != c.state || len(got.Findings) != c.kept || got.Omitted.Findings != c.omitted {
			t.Errorf("%s: %+v findings=%d omitted=%+v", name, ch, len(got.Findings), got.Omitted)
		}
		if ch.Reason != "timeout" || c.state == findings.Fail && ch.Completeness != "partial" {
			t.Errorf("%s: a window result is a partial timeout: %+v", name, ch)
		}
	}
}

// A result in time needs no association; the rule is for the window alone.
func TestResultsInTimeAreNotHeldToTheWindowRule(t *testing.T) {
	s, _ := supervisor(map[string]Check{id: fake(func(context.Context, string) (Result, error) {
		return Result{State: findings.Fail, Findings: []findings.Finding{found(t, id, "app.example.com", "k")}, Observations: seen("a")}, nil
	})})
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	s.observed = evidence{"a": "answer"}.of
	got, _ := s.Run(context.Background(), planned(id))
	if got.Checks[0].State != findings.Fail || len(got.Findings) != 1 || got.Checks[0].Completeness == "partial" && got.Checks[0].Reason == "timeout" {
		t.Errorf("%+v", got.Checks[0])
	}
}

// Termination at the acceptance point still beats a supported window result, and
// what was accepted earlier stays.
func TestSupportedWindowFindingsStillYieldToTermination(t *testing.T) {
	var calls atomic.Int32
	ended := make(chan struct{})
	mk := func(name string) Check {
		return fake(func(ctx context.Context, _ string) (Result, error) {
			fs := []findings.Finding{found(t, name, "app.example.com", "k")}
			if name == "second" {
				<-ctx.Done()
			}
			return Result{State: findings.Fail, Findings: fs, Observations: seen("a"), Support: supports(fs, []string{"m"})}, nil
		})
	}
	s, g := supervisor(map[string]Check{"first": mk("first"), "second": mk("second")})
	g.ended = ended
	s.Concurrency = 1
	s.CheckTimeout = 300 * time.Millisecond
	s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}} }
	ev := stamped{"m": time.Now().Add(-time.Hour)}
	s.observed, s.observedAt = ev.of, ev.at
	s.beforeCommit = func() {
		if calls.Add(1) == 2 {
			close(ended)
		}
	}
	got, _ := s.Run(context.Background(), planned("first", "second"))
	if len(got.Findings) != 1 || got.Findings[0].CheckID != "first" || got.Checks[1].State != findings.Error || got.Checks[1].Reason != "cancelled" {
		t.Errorf("%+v %d", got.Checks, len(got.Findings))
	}
}
