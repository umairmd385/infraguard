package engine

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

type fakeGuard struct {
	mu               sync.Mutex
	issued, released []string
	refuse           bool
	ended            chan struct{} // nil: never
	slowIssue        bool
	handleDeadline   time.Time // when Issue read the clock
}

func (g *fakeGuard) Issue(check, asset string, ops ...string) (netguard.Handle, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refuse {
		return netguard.Handle{}, netguard.ErrRefused
	}
	g.issued = append(g.issued, check+" "+asset+" "+ops[0])
	g.handleDeadline = time.Now() // the guard reads the clock as it issues
	if g.slowIssue {
		time.Sleep(50 * time.Millisecond)
	}
	return netguard.Handle{}, nil
}

func (g *fakeGuard) Ended() <-chan struct{} { return g.ended }

func (g *fakeGuard) Release(netguard.Handle) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.released = append(g.released, "")
}

type fake func(ctx context.Context, target string) (Result, error)

func (fake) Version() string              { return "1" }
func (fake) Operations(t string) []string { return []string{"dns:" + t + ":A"} }
func (f fake) run(ctx context.Context, _ netguard.Handle, target string) (Result, error) {
	return f(ctx, target)
}

// Run reports the one expected observation unless the check said something of
// the scope itself.
func (f fake) Run(ctx context.Context, h netguard.Handle, target string) (Result, error) {
	r, err := f.run(ctx, h, target)
	return observedOne(r), err
}

func observedOne(r Result) Result {
	if r.Observations == nil && findings.Verdict(r.State) {
		r.Observations = []findings.Observation{{ID: "one", Status: findings.Observed}}
	}
	return r
}

func oneMember(planner.Check) *Scope { return &Scope{Expected: []string{"one"}, Verified: all} }

func passing(context.Context, string) (Result, error) { return Result{State: findings.Pass}, nil }

func planned(ids ...string) []planner.Check {
	var out []planner.Check
	for _, id := range ids {
		out = append(out, planner.Check{ID: id, Module: "dns", Target: "app.example.com", Mandatory: true})
	}
	return out
}

func found(t *testing.T, id, target, key string) findings.Finding {
	t.Helper()
	f, err := findings.New(findings.Input{CheckID: id, CheckVersion: "1",
		Asset: findings.Asset{Kind: "domain", Name: target}, Key: key, State: findings.Fail,
		Severity: "high", Confidence: "high", Title: "t", Remediation: findings.Remediation{General: "g"}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func supervisor(checks map[string]Check) (*Supervisor, *fakeGuard) {
	g := &fakeGuard{}
	// The fake's handles are zero values, which the real method calls failed.
	healthy := func(netguard.Handle) error { return nil }
	return &Supervisor{Guard: g, Checks: checks, Concurrency: 2, CheckTimeout: time.Second, handleErr: healthy,
		Expect: oneMember, unfinished: func(netguard.Handle) bool { return false }}, g
}

func states(r Results) []string {
	var out []string
	for _, c := range r.Checks {
		out = append(out, c.ID+"="+string(c.State)+" "+c.Reason)
	}
	return out
}

// Every planned check is in the results once, in plan order, whatever happened.
func TestEveryPlannedCheckIsAccountedFor(t *testing.T) {
	bad := found(t, "other", "app.example.com", "k")
	s, g := supervisor(map[string]Check{
		"pass":  fake(passing),
		"error": fake(func(context.Context, string) (Result, error) { return Result{State: findings.Pass}, errors.New("x") }),
		"na": fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.NotApplicable, Reason: "asset_kind"}, nil
		}),
		"badna": fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.NotApplicable, Reason: "timed out"}, nil
		}),
		"skip": fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.Skipped, Reason: "r"}, nil
		}),
		"zero":   fake(func(context.Context, string) (Result, error) { return Result{}, nil }),
		"nofind": fake(func(context.Context, string) (Result, error) { return Result{State: findings.Fail}, nil }),
		"foreign": fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.Fail, Findings: []findings.Finding{bad}}, nil
		}),
		"onpass": fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.Pass, Findings: []findings.Finding{bad}}, nil
		}),
	})
	s.Expect = func(c planner.Check) *Scope {
		if c.ID == "na" { // established outside the check
			return &Scope{NotApplicable: "asset_kind"}
		}
		return oneMember(c)
	}
	got, err := s.Run(context.Background(), planned("pass", "error", "na", "badna", "skip", "zero", "nofind", "foreign", "onpass", "absent"))
	want := []string{"pass=PASS ", "error=ERROR failed", "na=NOT_APPLICABLE asset_kind", "badna=ERROR invalid_result",
		"skip=ERROR invalid_result", "zero=ERROR invalid_result", "nofind=ERROR invalid_result",
		"foreign=ERROR invalid_result", "onpass=ERROR invalid_result", "absent=SKIPPED not_implemented"}
	if err != nil || !slices.Equal(states(got), want) || got.Internal || got.Aborted || len(got.Findings) != 0 {
		t.Fatalf("%v %v %+v", err, states(got), got)
	}
	// A check that is not implemented is given nothing.
	if len(g.issued) != 9 || len(g.released) != 9 {
		t.Errorf("issued %d released %d", len(g.issued), len(g.released))
	}
	if !got.Checks[0].Mandatory || got.Checks[0].Version != "1" || got.Checks[0].Target != "app.example.com" {
		t.Errorf("%+v", got.Checks[0])
	}
}

func TestFindingsAreKeptWithinLimitsAndTheRestCounted(t *testing.T) {
	s, _ := supervisor(map[string]Check{"many": fake(func(_ context.Context, target string) (Result, error) {
		r := Result{State: findings.Fail}
		for i := range findings.MaxFindingsPerCheck + 3 {
			r.Findings = append(r.Findings, found(t, "many", target, strconv.Itoa(i)))
		}
		return r, nil
	})})
	got, err := s.Run(context.Background(), planned("many"))
	if err != nil || got.Checks[0].State != findings.Fail || len(got.Findings) != findings.MaxFindingsPerCheck || got.Omitted.Findings != 3 {
		t.Fatalf("%v %d %+v", states(got), len(got.Findings), got.Omitted)
	}
}

// Accepted findings are marked before the per-check limit applies, so a check
// that fills it with live ones neither loses them nor is made incomplete by them.
func TestExceptionsApplyBeforeThePerCheckLimit(t *testing.T) {
	var list []findings.Finding
	for i := range findings.MaxFindingsPerCheck {
		list = append(list, found(t, "dns.x", "app.example.com", strconv.Itoa(i)))
	}
	known := found(t, "dns.x", "app.example.com", "known")
	list = append(list, known)
	s, _ := supervisor(map[string]Check{"dns.x": fake(func(context.Context, string) (Result, error) {
		return Result{State: findings.Fail, Findings: list}, nil
	})})
	now := time.Now()
	set, err := findings.NewExceptionSet([]findings.Exception{{
		ID: "EX-1", Activity: "baseline", Fingerprint: known.Fingerprint, CheckID: known.CheckID,
		AssetKind: known.Asset.Kind, Asset: known.Asset.Name, StableKey: known.Key, MaxSeverity: "critical",
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}, "baseline", now)
	if err != nil {
		t.Fatal(err)
	}
	s.Exceptions = set
	for range 2 { // the set outlives a run
		got, err := s.Run(context.Background(), planned("dns.x"))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Findings) != len(list) || got.Omitted.Findings != 0 || len(set.Applied(got.Findings)) != 1 {
			t.Fatalf("%d findings, %d omitted, applied %v", len(got.Findings), got.Omitted.Findings, set.Applied(got.Findings))
		}
	}
}

func TestRefusedHandleIsAnErrorAndNothingRuns(t *testing.T) {
	var ran atomic.Bool
	s, g := supervisor(map[string]Check{"a": fake(func(context.Context, string) (Result, error) {
		ran.Store(true)
		return Result{State: findings.Pass}, nil
	})})
	g.refuse = true
	got, _ := s.Run(context.Background(), planned("a"))
	if ran.Load() || !slices.Equal(states(got), []string{"a=ERROR refused"}) {
		t.Fatal(ran.Load(), states(got))
	}
}

// ADR-0008: an internal failure aborts the run (IG-M1D-F03). Nothing more starts.
func TestPanicIsAnErrorAndAnInternalFailure(t *testing.T) {
	s, g := supervisor(map[string]Check{"boom": fake(func(context.Context, string) (Result, error) { panic("secret") }), "ok": fake(passing)})
	s.Concurrency = 1
	got, err := s.Run(context.Background(), planned("boom", "ok"))
	if err != nil || !got.Internal || !got.Aborted || !slices.Equal(states(got), []string{"boom=ERROR panic", "ok=SKIPPED cancelled"}) || len(g.released) != 1 {
		t.Fatalf("%v %v %+v", err, states(got), got)
	}
}

// IG-M1D-F01: a check that ignores cancellation and is given up on still
// occupies its slot, so live executions never exceed the limit.
// A check that returns frees its slot for the next (IG-M1D-F01).
func TestFinishedCheckFreesItsSlot(t *testing.T) {
	s, _ := supervisor(map[string]Check{"a": fake(passing), "b": fake(passing), "c": fake(passing)})
	s.Concurrency = 1
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, _ := s.Run(ctx, planned("a", "b", "c"))
	if got.Aborted || !slices.Equal(states(got), []string{"a=PASS ", "b=PASS ", "c=PASS "}) {
		t.Fatal(states(got))
	}
}

func TestAbandonedChecksKeepTheirSlot(t *testing.T) {
	for _, limit := range []int{1, 3} {
		var live, most atomic.Int32
		release := make(chan struct{})
		s, _ := supervisor(map[string]Check{})
		var ids []string
		for i := range 8 {
			id := "d" + strconv.Itoa(i)
			ids = append(ids, id)
			s.Checks[id] = fake(func(context.Context, string) (Result, error) {
				n := live.Add(1)
				for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
				}
				<-release // deaf: ignores its context
				live.Add(-1)
				return Result{State: findings.Pass}, nil
			})
		}
		s.Concurrency, s.CheckTimeout = limit, 30*time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		start := time.Now()
		got, err := s.Run(ctx, planned(ids...))
		cancel()
		if took := time.Since(start); err != nil || took > 2*time.Second || len(got.Checks) != 8 || most.Load() > int32(limit) {
			t.Fatalf("limit %d: %d live at once, %d results, %v after %v: %v", limit, most.Load(), len(got.Checks), err, took, states(got))
		}
		for _, c := range got.Checks {
			if c.State == findings.Pass || c.State == "" {
				t.Errorf("limit %d: %s is %q", limit, c.ID, c.State)
			}
		}
		close(release)
		for i := 0; live.Load() > 0 && i < 200; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		if live.Load() != 0 {
			t.Errorf("limit %d: %d still live", limit, live.Load())
		}
	}
}

// A check that overruns is ERROR, even if it ignores its context and later
// claims to have passed.
func TestCheckDeadline(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	s, g := supervisor(map[string]Check{
		"polite": fake(func(ctx context.Context, _ string) (Result, error) {
			<-ctx.Done()
			return Result{State: findings.Pass}, nil
		}),
		"deaf": fake(func(context.Context, string) (Result, error) { <-release; return Result{State: findings.Pass}, nil }),
	})
	s.CheckTimeout = 50 * time.Millisecond
	start := time.Now()
	got, _ := s.Run(context.Background(), planned("polite", "deaf"))
	if !slices.Equal(states(got), []string{"polite=ERROR timeout", "deaf=ERROR timeout"}) || got.Aborted ||
		time.Since(start) > time.Second || len(g.released) != 2 {
		t.Fatal(states(got), time.Since(start), len(g.released))
	}
}

func TestConcurrencyIsNeverExceeded(t *testing.T) {
	for _, limit := range []int{1, 3} {
		var running, most atomic.Int32
		s, _ := supervisor(map[string]Check{})
		var ids []string
		for i := range 250 { // more than the queue holds
			id := "c" + strconv.Itoa(i)
			ids = append(ids, id)
			s.Checks[id] = fake(func(context.Context, string) (Result, error) {
				n := running.Add(1)
				for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
				}
				time.Sleep(time.Millisecond)
				running.Add(-1)
				return Result{State: findings.Pass}, nil
			})
		}
		s.Concurrency = limit
		before := runtime.NumGoroutine()
		got, err := s.Run(context.Background(), planned(ids...))
		if err != nil || len(got.Checks) != 250 || most.Load() != int32(limit) {
			t.Fatalf("limit %d: %d at once, %d results, %v", limit, most.Load(), len(got.Checks), err)
		}
		for i := 0; runtime.NumGoroutine() > before && i < 100; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		if n := runtime.NumGoroutine() - before; n > 0 {
			t.Errorf("%d goroutines left", n)
		}
	}
}

// When the run ends, nothing more starts and nothing in flight is believed.
func TestEndedRunStopsSchedulingAndDiscardsLateResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var ran atomic.Int32
	s, g := supervisor(map[string]Check{
		"a": fake(func(context.Context, string) (Result, error) {
			ran.Add(1)
			cancel()
			return Result{State: findings.Pass}, nil
		}),
		"b": fake(passing), "c": fake(passing),
	})
	s.Concurrency = 1
	got, err := s.Run(ctx, planned("a", "b", "c"))
	want := []string{"a=ERROR cancelled", "b=SKIPPED cancelled", "c=SKIPPED cancelled"}
	if err != nil || !got.Aborted || !slices.Equal(states(got), want) || len(g.issued) != 1 {
		t.Fatalf("%v %v issued=%d", err, states(got), len(g.issued))
	}
}

func TestPlanAndSettingsAreBounded(t *testing.T) {
	s, _ := supervisor(nil)
	if _, err := s.Run(context.Background(), make([]planner.Check, MaxChecks+1)); !errors.Is(err, ErrPlan) {
		t.Error(err)
	}
	for _, change := range []func(){func() { s.Concurrency = 0 }, func() { s.Concurrency = 11 }, func() { s.CheckTimeout = 0 }} {
		s, _ = supervisor(nil)
		change()
		if _, err := s.Run(context.Background(), planned("a")); !errors.Is(err, ErrPlan) {
			t.Error(err)
		}
	}
}

func TestDuplicatePlannedCheckIsRejected(t *testing.T) {
	s, g := supervisor(map[string]Check{"a": fake(passing)})
	dup := []planner.Check{
		{ID: "a", Module: "dns", Target: "app.example.com", Mandatory: true},
		{ID: "a", Module: "dns", Target: "app.example.com", Mandatory: true},
	}
	if _, err := s.Run(context.Background(), dup); !errors.Is(err, ErrPlan) {
		t.Fatalf("duplicate (ID, Target): got %v, want ErrPlan", err)
	}
	if len(g.issued) != 0 {
		t.Fatalf("issued %d handles for rejected duplicate plan", len(g.issued))
	}

	distinctTargets := []planner.Check{
		{ID: "a", Module: "dns", Target: "one.example.com", Mandatory: true},
		{ID: "a", Module: "dns", Target: "two.example.com", Mandatory: true},
	}
	got, err := s.Run(context.Background(), distinctTargets)
	if err != nil || !slices.Equal(states(got), []string{"a=PASS ", "a=PASS "}) {
		t.Fatalf("distinct targets: err=%v states=%v", err, states(got))
	}
}

// The deadline is read from the clock too: a result can arrive after it and
// before the context's timer has acted.
func TestResultPastTheDeadlineIsNotBelievedBeforeTheTimerActs(t *testing.T) {
	s, _ := supervisor(map[string]Check{"a": fake(passing)})
	s.CheckTimeout = time.Hour
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	got, _ := s.Run(context.Background(), planned("a"))
	if !slices.Equal(states(got), []string{"a=ERROR timeout"}) {
		t.Fatal(states(got))
	}
}

// A guard that can no longer grant anything (storage failed, run over, closed)
// ends the run; a refusal of one operation does not.
func TestGuardFailureAbortsAndStopsWhatIsInFlight(t *testing.T) {
	started, cancelled := make(chan struct{}), make(chan struct{})
	s, g := supervisor(map[string]Check{
		"slow": fake(func(ctx context.Context, _ string) (Result, error) {
			close(started)
			select {
			case <-ctx.Done():
				close(cancelled)
			case <-time.After(2 * time.Second):
			}
			return Result{State: findings.Pass}, nil
		}),
		"next": fake(passing), "later": fake(passing),
	})
	s.CheckTimeout = 5 * time.Second
	s.Guard = &failingGuard{fakeGuard: g, from: "next", wait: started, err: errors.New("storage write failed")}
	start := time.Now()
	got, err := s.Run(context.Background(), planned("slow", "next", "later"))
	want := []string{"slow=ERROR cancelled", "next=ERROR guard", "later=SKIPPED cancelled"}
	if err != nil || !got.Aborted || time.Since(start) > time.Second {
		t.Fatalf("%v aborted=%v after %v: %v", err, got.Aborted, time.Since(start), states(got))
	}
	select { // the supervisor does not wait for a check it has given up on
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("the check in flight was not cancelled")
	}
	if !slices.Equal(states(got), want) {
		t.Fatal(states(got))
	}
}

func TestRefusalDoesNotAbort(t *testing.T) {
	s, g := supervisor(map[string]Check{"a": fake(passing), "b": fake(passing)})
	g.refuse = true
	got, _ := s.Run(context.Background(), planned("a", "b"))
	if got.Aborted || !slices.Equal(states(got), []string{"a=ERROR refused", "b=ERROR refused"}) {
		t.Fatal(got.Aborted, states(got))
	}
}

type failingGuard struct {
	*fakeGuard
	from string
	wait chan struct{}
	err  error
}

func (g *failingGuard) Issue(check, asset string, ops ...string) (netguard.Handle, error) {
	if check == g.from {
		<-g.wait
		return netguard.Handle{}, g.err
	}
	return g.fakeGuard.Issue(check, asset, ops...)
}

// Nothing a check with a failed handle says or found is kept (M1D-R01).
func TestFailedHandleDiscardsWhatTheCheckClaims(t *testing.T) {
	f := found(t, "fail", "app.example.com", "k")
	s, _ := supervisor(map[string]Check{
		"fail": fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.Fail, Findings: []findings.Finding{f}}, nil
		}),
		"error": fake(func(context.Context, string) (Result, error) { return Result{}, netguard.ErrRefused }),
	})
	s.handleErr = func(netguard.Handle) error { return netguard.ErrRefused }
	got, err := s.Run(context.Background(), planned("fail", "error"))
	if want := []string{"fail=ERROR refused", "error=ERROR refused"}; err != nil || !slices.Equal(states(got), want) || len(got.Findings) != 0 {
		t.Fatalf("%v %v findings=%d", err, states(got), len(got.Findings))
	}
}

// IG-M1D-R1-02: a result that arrives after the guard ended is not believed,
// even before the watcher has acted on the notification.
func TestResultAfterTheGuardEndedIsDiscardedBeforeTheWatcherActs(t *testing.T) {
	ended, hold := make(chan struct{}), make(chan struct{})
	bad := found(t, "later", "app.example.com", "k")
	s, g := supervisor(map[string]Check{
		"first": fake(func(context.Context, string) (Result, error) { close(ended); return Result{State: findings.Pass}, nil }),
		"later": fake(func(context.Context, string) (Result, error) {
			return Result{State: findings.Fail, Findings: []findings.Finding{bad}}, nil
		}),
	})
	g.ended = ended
	s.Concurrency = 1
	s.watchHook = func() { <-hold } // the watcher cannot act until the run is over
	got, err := s.Run(context.Background(), planned("first", "later"))
	close(hold)
	if err != nil || !got.Aborted || len(got.Findings) != 0 || engine_summary(got) == "complete" {
		t.Fatalf("%v aborted=%v findings=%d %v", err, got.Aborted, len(got.Findings), states(got))
	}
	for _, c := range got.Checks {
		if c.State == findings.Pass || c.State == findings.Fail {
			t.Errorf("believed after the guard ended: %v", states(got))
		}
	}
}

func engine_summary(r Results) string { return Summarise(r).Execution }

// A panic in one of several concurrent checks cancels the others and stops
// scheduling (IG-M1D-F03).
func TestConcurrentPanicCancelsActiveChecksAndStopsScheduling(t *testing.T) {
	var started atomic.Int32
	waiting := make(chan struct{}, 2)
	s, _ := supervisor(map[string]Check{
		"boom": fake(func(ctx context.Context, _ string) (Result, error) {
			<-waiting
			<-waiting // both others are running
			panic("secret")
		}),
		"w1": fake(func(ctx context.Context, _ string) (Result, error) {
			started.Add(1)
			waiting <- struct{}{}
			<-ctx.Done()
			return Result{State: findings.Pass}, nil
		}),
		"w2": fake(func(ctx context.Context, _ string) (Result, error) {
			started.Add(1)
			waiting <- struct{}{}
			<-ctx.Done()
			return Result{State: findings.Pass}, nil
		}),
		"l1": fake(passing), "l2": fake(passing),
	})
	s.Concurrency, s.CheckTimeout = 3, 10*time.Second
	start := time.Now()
	got, _ := s.Run(context.Background(), planned("boom", "w1", "w2", "l1", "l2"))
	want := []string{"boom=ERROR panic", "w1=ERROR cancelled", "w2=ERROR cancelled", "l1=SKIPPED cancelled", "l2=SKIPPED cancelled"}
	if !got.Internal || !got.Aborted || !slices.Equal(states(got), want) || time.Since(start) > 2*time.Second {
		t.Fatal(states(got), got.Internal, got.Aborted, time.Since(start))
	}
}

// IG-M1D-R1: a slot belongs to the run that took it. A check abandoned in one
// run must not free a slot of the next.
func TestAbandonedCheckOfAnEarlierRunDoesNotFreeASlotOfThisOne(t *testing.T) {
	var live, most atomic.Int32
	count := func() {
		n := live.Add(1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
	}
	release1, release2 := make(chan struct{}), make(chan struct{})
	s, _ := supervisor(map[string]Check{
		"deaf1": fake(func(context.Context, string) (Result, error) { <-release1; return Result{State: findings.Pass}, nil }),
		"deaf2": fake(func(context.Context, string) (Result, error) {
			count()
			<-release2
			live.Add(-1)
			return Result{State: findings.Pass}, nil
		}),
		"next": fake(func(context.Context, string) (Result, error) {
			count()
			live.Add(-1)
			return Result{State: findings.Pass}, nil
		}),
	})
	s.Concurrency, s.CheckTimeout = 1, 30*time.Millisecond
	ctx1, cancel1 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = s.Run(ctx1, planned("deaf1"))
	cancel1()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	done := make(chan struct{})
	go func() { _, _ = s.Run(ctx2, planned("deaf2", "next")); close(done) }()
	for live.Load() < 1 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // deaf2 is abandoned and holds this run's only slot
	close(release1)                    // the first run's goroutine now returns
	time.Sleep(100 * time.Millisecond)
	close(release2)
	<-done
	if most.Load() != 1 {
		t.Fatalf("%d live at once in the second run", most.Load())
	}
}

func TestSupervisorRunRejectsNilContextOrNilGuard(t *testing.T) {
	s := &Supervisor{Checks: map[string]Check{"one": fake(passing)}, Concurrency: 1, CheckTimeout: time.Second}
	if _, err := s.Run(context.Background(), planned("one")); !errors.Is(err, ErrPlan) {
		t.Fatalf("nil Guard got %v, want ErrPlan", err)
	}
	s.Guard = &fakeGuard{}
	if _, err := s.Run(nil, planned("one")); !errors.Is(err, ErrPlan) {
		t.Fatalf("nil Context got %v, want ErrPlan", err)
	}
}
