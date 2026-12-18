package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

// says is a check that returns exactly this, with nothing filled in for it.
type saysExactly struct {
	r   Result
	err error
}

func (saysExactly) Version() string            { return "1" }
func (saysExactly) Operations(string) []string { return []string{"dns:x:A"} }
func (s saysExactly) Run(context.Context, netguard.Handle, string) (Result, error) {
	return s.r, s.err
}

func seen(ids ...string) []findings.Observation {
	var out []findings.Observation
	for _, id := range ids {
		out = append(out, findings.Observation{ID: id, Status: findings.Observed})
	}
	return out
}

func missed(id, reason string) findings.Observation {
	return findings.Observation{ID: id, Status: findings.Incomplete, Reason: reason}
}

const id = "tls.protocols"

// grade runs one mandatory check against a scope and returns what is recorded.
func grade(t *testing.T, scope *Scope, c saysExactly, unfinished bool) (findings.Check, Results) {
	t.Helper()
	s, _ := supervisor(map[string]Check{id: c})
	s.Expect = func(planner.Check) *Scope { return scope }
	s.unfinished = func(netguard.Handle) bool { return unfinished }
	got, err := s.Run(context.Background(), planned(id))
	if err != nil {
		t.Fatal(err)
	}
	got.MinRatio = 0.8
	return got.Checks[0], got
}

func TestSupervisorGradesCompleteness(t *testing.T) {
	two := &Scope{Expected: []string{"a", "b"}, Verified: all}
	one := []findings.Finding{found(t, id, "app.example.com", "k")}
	both, half := seen("a", "b"), append(seen("a"), missed("b", "timeout"))
	for name, c := range map[string]struct {
		scope        *Scope
		result       Result
		err          error
		unfinished   bool
		state        findings.State
		completeness string
		findings     int
	}{
		"complete pass":      {two, Result{State: findings.Pass, Observations: both}, nil, false, findings.Pass, "complete", 0},
		"complete fail":      {two, Result{State: findings.Fail, Findings: one, Observations: both}, nil, false, findings.Fail, "complete", 1},
		"complete warning":   {two, Result{State: findings.Warning, Findings: one, Observations: both}, nil, false, findings.Warning, "complete", 1},
		"complete unknown":   {two, Result{State: findings.Unknown, Observations: both}, nil, false, findings.Unknown, "complete", 0},
		"partial unknown":    {two, Result{State: findings.Unknown, Observations: half}, nil, false, findings.Unknown, "partial", 0},
		"partial fail":       {two, Result{State: findings.Fail, Findings: one, Observations: half}, nil, false, findings.Fail, "partial", 1},
		"partial pass":       {two, Result{State: findings.Pass, Observations: half}, nil, false, findings.Error, "", 0},
		"missing is partial": {two, Result{State: findings.Fail, Findings: one, Observations: seen("a")}, nil, false, findings.Fail, "partial", 1},
		"pass with missing":  {two, Result{State: findings.Pass, Observations: seen("a")}, nil, false, findings.Error, "", 0},
		"pass, none given":   {two, Result{State: findings.Pass}, nil, false, findings.Error, "", 0},
		"abandoned op, pass": {two, Result{State: findings.Pass, Observations: both}, nil, true, findings.Error, "", 0},
		"abandoned op, fail": {two, Result{State: findings.Fail, Findings: one, Observations: both}, nil, true, findings.Fail, "partial", 1},
		"error with finding": {two, Result{State: findings.Fail, Findings: one, Observations: half}, errors.New("x"), false, findings.Fail, "partial", 1},
		"error alone":        {two, Result{State: findings.Unknown, Observations: both}, errors.New("x"), false, findings.Error, "", 0},
		"no scope, pass":     {nil, Result{State: findings.Pass}, nil, false, findings.Unknown, "partial", 0},
		"no scope, fail":     {nil, Result{State: findings.Fail, Findings: one}, nil, false, findings.Fail, "partial", 1},
		"empty scope":        {&Scope{}, Result{State: findings.Pass}, nil, false, findings.Error, "", 0},
		"duplicate":          {two, Result{State: findings.Pass, Observations: seen("a", "a", "b")}, nil, false, findings.Error, "", 0},
		"unexpected":         {two, Result{State: findings.Pass, Observations: seen("a", "b", "c")}, nil, false, findings.Error, "", 0},
		"scope invented":     {nil, Result{State: findings.Unknown, Observations: seen("a")}, nil, false, findings.Error, "", 0},
		"check says untested": {two, Result{State: findings.Pass, Observations: append(seen("a"),
			findings.Observation{ID: "b", Status: findings.Untested, Reason: "sampling"})}, nil, false, findings.Error, "", 0},
		"unlisted reason":  {two, Result{State: findings.Unknown, Observations: append(seen("a"), missed("b", "server said no"))}, nil, false, findings.Error, "", 0},
		"free text reason": {two, Result{State: findings.Unknown, Reason: "Server: nginx 1.2", Observations: both}, nil, false, findings.Error, "", 0},
		"fail, no finding": {two, Result{State: findings.Fail, Observations: both}, nil, false, findings.Error, "", 0},
		"unapproved sampling": {&Scope{Expected: []string{"a", "b"}, Untested: []string{"c"}, Sampling: "whatever"},
			Result{State: findings.Pass, Observations: both}, nil, false, findings.Error, "", 0},
		"untested, no policy": {&Scope{Expected: []string{"a", "b"}, Untested: []string{"c"}},
			Result{State: findings.Pass, Observations: both}, nil, false, findings.Error, "", 0},
	} {
		got, all := grade(t, c.scope, saysExactly{c.result, c.err}, c.unfinished)
		if got.State != c.state || got.Completeness != c.completeness || len(all.Findings) != c.findings {
			t.Errorf("%s: %s %q %q, %d findings", name, got.State, got.Completeness, got.Reason, len(all.Findings))
		}
		s := Summarise(all)
		conclusive := got.Completeness == "complete" && got.State != findings.Unknown
		if (s.Coverage.Conclusive == 1) != conclusive || (s.Coverage.Status == "sufficient") != conclusive {
			t.Errorf("%s: coverage %+v", name, s.Coverage)
		}
	}
}

// A completed sampled procedure is conclusive and says what it did not cover.
func TestSampledProcedureIsNotFullCoverage(t *testing.T) {
	scope := &Scope{Expected: []string{"192.0.2.1"}, Untested: []string{"192.0.2.2"}, Sampling: "first-address", Verified: all}
	got, all := grade(t, scope, saysExactly{r: Result{State: findings.Pass, Observations: seen("192.0.2.1")}}, false)
	want := []findings.Observation{{ID: "192.0.2.1", Status: "observed"}, {ID: "192.0.2.2", Status: "untested", Reason: "sampling"}}
	if got.State != findings.Pass || got.Completeness != "complete" || got.Sampling != "first-address" ||
		!slices.Equal(got.Observations, want) || Summarise(all).Coverage.Conclusive != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestNonApplicabilityNeedsAnIndependentReasonForThatCheck(t *testing.T) {
	na := func(reason string) saysExactly {
		return saysExactly{r: Result{State: findings.NotApplicable, Reason: reason}}
	}
	for name, c := range map[string]struct {
		scope  *Scope
		reason string
		want   findings.State
	}{
		"supported":        {&Scope{NotApplicable: "no_https_listener_declared"}, "no_https_listener_declared", findings.NotApplicable},
		"claimed only":     {&Scope{Expected: []string{"a"}}, "no_https_listener_declared", findings.Error},
		"no scope":         {nil, "no_https_listener_declared", findings.Error},
		"another reason":   {&Scope{NotApplicable: "asset_kind"}, "no_https_listener_declared", findings.Error},
		"another check's":  {&Scope{NotApplicable: "no_dkim_selectors_declared"}, "no_dkim_selectors_declared", findings.Error},
		"a missing record": {&Scope{NotApplicable: "no_mx"}, "no_mx", findings.Error},
		"free text":        {&Scope{NotApplicable: "handshake failed"}, "handshake failed", findings.Error},
	} {
		if got, _ := grade(t, c.scope, na(c.reason), false); got.State != c.want {
			t.Errorf("%s: %s %s", name, got.State, got.Reason)
		}
	}
}

// Authority that ends, and a deadline, keep their precedence over any claim.
func TestLateResultsAreNotBelieved(t *testing.T) {
	good := Result{State: findings.Fail, Findings: []findings.Finding{found(t, id, "app.example.com", "k")}, Observations: seen("a")}
	for name, c := range map[string]struct {
		end  bool
		want string
	}{"authority ended": {true, "cancelled"}, "deadline": {false, "timeout"}} {
		s, g := supervisor(nil)
		s.CheckTimeout = 100 * time.Millisecond
		ended := make(chan struct{})
		g.ended = ended
		s.Expect = func(planner.Check) *Scope { return &Scope{Expected: []string{"a"}, Verified: all} }
		s.unfinished = func(netguard.Handle) bool { return false }
		s.Checks = map[string]Check{id: fake(func(ctx context.Context, _ string) (Result, error) {
			if c.end {
				close(ended)
			}
			<-ctx.Done()
			if !c.end {
				time.Sleep(300 * time.Millisecond) // past the hard deadline too (F0: a check that returns in between is kept)
			}
			return good, nil
		})}
		got, err := s.Run(context.Background(), planned(id))
		if err != nil || got.Checks[0].State != findings.Error || got.Checks[0].Reason != c.want || len(got.Findings) != 0 {
			t.Errorf("%s: %v %+v", name, err, got)
		}
	}
}

func TestObservationsAreBounded(t *testing.T) {
	var ids []string
	for i := range 17 {
		ids = append(ids, fmt.Sprint("m", i))
	}
	for name, scope := range map[string]*Scope{
		"too many":    {Expected: ids},
		"long id":     {Expected: []string{strings.Repeat("a", 200)}},
		"remote text": {Expected: []string{"Set-Cookie: x=1"}},
	} {
		if got, _ := grade(t, scope, saysExactly{r: Result{State: findings.Unknown}}, false); got.State != findings.Error {
			t.Errorf("%s: %s", name, got.State)
		}
	}
}

// A complete optional check beside it changes nothing for a partial mandatory one,
// even when the ratio is met.
func TestPartialMandatoryCheckForcesInsufficientCoverage(t *testing.T) {
	done := findings.Check{ID: "b", Target: "t", State: findings.Pass, Completeness: findings.Complete}
	part := findings.Check{ID: "a", Target: "t", State: findings.Fail, Completeness: findings.Partial, Mandatory: true}
	got := Summarise(Results{Checks: []findings.Check{done, done, done, done, part}, MinRatio: 0.8})
	if got.Coverage.Status != "insufficient" || got.Coverage.Conclusive != 4 || got.Outcome == "no_findings" {
		t.Fatalf("%+v", got)
	}
	part.Mandatory = false
	if got := Summarise(Results{Checks: []findings.Check{done, done, done, done, part}, MinRatio: 0.8}); got.Coverage.Status != "sufficient" {
		t.Fatalf("an optional partial check within the ratio: %+v", got)
	}
}
