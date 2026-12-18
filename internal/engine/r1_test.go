package engine

import (
	"context"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

func all(string) bool { return true }

// H01: a check's word that it observed something completes nothing.
func TestAReportedObservationIsNotAVerifiedOne(t *testing.T) {
	one := []findings.Finding{found(t, id, "app.example.com", "k")}
	for name, c := range map[string]struct {
		verified     func(string) bool
		result       Result
		state        findings.State
		completeness string
		status       string
		findings     int
	}{
		"nothing verifies, pass":  {nil, Result{State: findings.Pass, Observations: seen("a")}, findings.Unknown, "partial", "reported", 0},
		"nothing verifies, fail":  {nil, Result{State: findings.Fail, Findings: one, Observations: seen("a")}, findings.Fail, "partial", "reported", 1},
		"verifier says no":        {func(string) bool { return false }, Result{State: findings.Pass, Observations: seen("a")}, findings.Unknown, "partial", "reported", 0},
		"established from inputs": {all, Result{State: findings.Pass, Observations: seen("a")}, findings.Pass, "complete", "observed", 0},
		"verified but unreported": {all, Result{State: findings.Unknown}, findings.Unknown, "partial", "incomplete", 0},
	} {
		scope := &Scope{Expected: []string{"a"}, Verified: c.verified}
		got, res := grade(t, scope, saysExactly{r: c.result}, false)
		if got.State != c.state || got.Completeness != c.completeness || len(got.Observations) != 1 ||
			got.Observations[0].Status != c.status || len(res.Findings) != c.findings {
			t.Errorf("%s: %+v", name, got)
		}
		if s := Summarise(res); (s.Coverage.Conclusive == 1) != (c.completeness == "complete") {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

// H02: an observation that did not complete shows in the run, whatever the
// ratio says; one that completed and could not decide does not.
func TestPartialIsIncompleteExecutionAndInconclusiveIsNot(t *testing.T) {
	done := findings.Check{ID: "b", Target: "t", State: findings.Pass, Completeness: findings.Complete}
	for name, c := range map[string]struct {
		state                     findings.State
		completeness              string
		mandatory                 bool
		execution, outcome, cover string
		exit                      int
	}{
		"optional partial":           {findings.Unknown, "partial", false, "incomplete", "undetermined", "sufficient", ExitIncomplete},
		"optional unknown, complete": {findings.Unknown, "complete", false, "complete", "no_findings", "sufficient", ExitOK},
		"mandatory partial":          {findings.Unknown, "partial", true, "incomplete", "undetermined", "insufficient", ExitIncomplete},
	} {
		other := findings.Check{ID: "a", Target: "t", State: c.state, Completeness: c.completeness, Mandatory: c.mandatory}
		s := Summarise(Results{Checks: []findings.Check{done, done, done, done, other}, MinRatio: 0.8})
		got := ExitCode(s, nil, findings.Policy{FailOn: "high", FailOnMinConfidence: "medium"}, false)
		if s.Execution != c.execution || s.Outcome != c.outcome || s.Coverage.Status != c.cover || got != c.exit {
			t.Errorf("%s: %+v exit %d", name, s, got)
		}
	}
}

// M02
func TestContradictoryScopesAreRefused(t *testing.T) {
	for name, scope := range map[string]*Scope{
		"expected twice":    {Expected: []string{"a", "a"}},
		"untested twice":    {Expected: []string{"a"}, Untested: []string{"b", "b"}, Sampling: "first-address"},
		"both":              {Expected: []string{"a"}, Untested: []string{"a"}, Sampling: "first-address"},
		"empty member":      {Expected: []string{""}},
		"policy of another": {Expected: []string{"a"}, Sampling: "first-four-addresses"},
		"na with members":   {Expected: []string{"a"}, NotApplicable: "asset_kind"},
		"na with sampling":  {NotApplicable: "asset_kind", Sampling: "first-address"},
		"na with untested":  {NotApplicable: "asset_kind", Untested: []string{"a"}},
	} {
		claim := Result{State: findings.Unknown}
		if scope.NotApplicable != "" {
			claim = Result{State: findings.NotApplicable, Reason: "asset_kind"}
		}
		if got, _ := grade(t, scope, saysExactly{r: claim}, false); got.State != findings.Error {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestNoResultClaimsFullEndpointCoverage(t *testing.T) {
	for name, c := range map[string]struct {
		scope *Scope
		want  string
	}{
		"no untested, population unknown": {&Scope{Expected: []string{"a"}, Verified: all}, "unverified"},
		"sampled":                         {&Scope{Expected: []string{"a"}, Untested: []string{"b"}, Sampling: "first-address", Verified: all}, "sampled"},
		"sampled, one endpoint seen":      {&Scope{Expected: []string{"a"}, Sampling: "first-address", Verified: all}, "sampled"},
		"no scope":                        {nil, "unverified"},
	} {
		claim := Result{State: findings.Unknown}
		if c.scope != nil {
			claim.Observations = seen("a")
		}
		if got, _ := grade(t, c.scope, saysExactly{r: claim}, false); got.EndpointCoverage != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// M01: a result is accepted when the check returns it in time, and only then.
// Nothing is accepted before that, so a deadline leaves nothing to keep.
func TestOnlyAResultReturnedInTimeIsAccepted(t *testing.T) {
	good := Result{State: findings.Fail, Findings: []findings.Finding{found(t, id, "app.example.com", "k")}, Observations: seen("a")}
	for name, c := range map[string]struct {
		late bool
		want int
	}{"in time": {false, 1}, "after the deadline": {true, 0}} {
		s, _ := supervisor(map[string]Check{id: fake(func(ctx context.Context, _ string) (Result, error) {
			if c.late {
				<-ctx.Done()
				time.Sleep(300 * time.Millisecond) // past the hard deadline (F0)
			}
			return good, nil
		})})
		s.CheckTimeout = 100 * time.Millisecond
		s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}, Verified: all} }
		s.unfinished = func(netguard.Handle) bool { return false }
		got, err := s.Run(context.Background(), planned(id))
		if err != nil || len(got.Findings) != c.want {
			t.Errorf("%s: %v %+v", name, err, got.Checks)
		}
	}
}
