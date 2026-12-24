package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

// RESOURCE-LIMITS.
const (
	MaxChecks      = 30000
	maxQueue       = 100
	maxConcurrency = 10
)

// ErrPlan reports a plan or settings outside the limits; nothing was run.
var ErrPlan = errors.New("plan or supervisor settings are outside the limits")

// Guard grants and withdraws permission. *netguard.Guard is the real one.
type Guard interface {
	Issue(check, asset string, ops ...string) (netguard.Handle, error)
	Release(netguard.Handle)
	// Ended is closed when the guard can grant nothing more: the run is over or
	// the storage failed. It says nothing of why (IG-M1D-F04).
	Ended() <-chan struct{}
}

// Supervisor runs a plan.
type Supervisor struct {
	Guard        Guard
	Checks       map[string]Check // by ID; a missing one is not implemented
	Concurrency  int
	CheckTimeout time.Duration

	now          func() time.Time                             // nil: the clock; replaced only by tests
	watchHook    func()                                       // nil; tests hold the guard watcher here before it aborts
	handleErr    func(netguard.Handle) error                  // nil: Handle.Err; replaced only by tests
	unfinished   func(netguard.Handle) bool                   // nil: Handle.Unfinished; replaced only by tests
	observed     func(netguard.Handle, string) (string, bool) // nil: Handle.Observed; replaced only by tests
	beforeCommit func()                                       // test only: runs between grading and the acceptance point
	population   func(netguard.Handle) ([]netip.Addr, bool)   // nil: the guard's; replaced only by tests

	active map[string]Check // the source in use for this run

	// Registry holds the validated checks. It is the only way production code
	// supplies any; Checks is for fixtures (docs/design/CHECK-REGISTRY.md).
	Registry Registry

	// Expect gives the scope of a planned check. Without it, or where it gives
	// nil, nothing is complete.
	Expect func(planner.Check) *Scope
	// ExpectWithGuard builds Scope from guard-side evidence (Handle.Observed and
	// Guard.Population) for wired checks; when non-nil it takes precedence over Expect.
	ExpectWithGuard func(planner.Check, netguard.Handle) *Scope

	// Exceptions accepts findings of the run; the zero value accepts nothing.
	Exceptions findings.ExceptionSet

	mu        sync.Mutex
	collector findings.Collector
	omitted   findings.Omitted // beyond a single check's limit
	internal  bool
}

// Run accounts for every planned check, in plan order. ctx ends with the run:
// its timeout, a signal, expiry or revocation. A guard that can no longer grant
// anything, as after a storage failure, also ends it. The caller sets MinRatio
// on the results.
func (s *Supervisor) Run(ctx context.Context, plan []planner.Check) (Results, error) {
	if ctx == nil || s.Guard == nil || len(plan) > MaxChecks || s.Concurrency < 1 || s.Concurrency > maxConcurrency || s.CheckTimeout <= 0 {
		return Results{}, ErrPlan
	}
	// Checks come from the validated registry or, in fixtures, from Checks; never both.
	if len(s.Registry.checks) > 0 && s.Checks != nil {
		return Results{}, ErrPlan
	}
	type checkKey struct{ id, target string }
	seen := make(map[checkKey]bool, len(plan))
	for _, c := range plan {
		k := checkKey{c.ID, c.Target}
		if seen[k] {
			return Results{}, ErrPlan
		}
		seen[k] = true
	}
	s.active = s.Checks
	if len(s.Registry.checks) > 0 {
		s.active = s.Registry.checks
	}
	s.collector, s.omitted, s.internal = findings.Collector{Exceptions: s.Exceptions}, findings.Omitted{}, false
	// Live check executions. A slot is held until the check returns, and belongs
	// to this run: a check abandoned by it can free nothing of a later run.
	slots := make(chan struct{}, s.Concurrency)
	ctx, abort := context.WithCancel(ctx)
	defer abort()
	// The guard ending ends the run now, not at the next handle.
	go func() {
		select {
		case <-s.Guard.Ended():
			if s.watchHook != nil {
				s.watchHook()
			}
			abort()
		case <-ctx.Done():
		}
	}()
	out := make([]findings.Check, len(plan))
	queue := make(chan int, maxQueue)
	var workers sync.WaitGroup
	for range s.Concurrency {
		workers.Go(func() {
			for i := range queue {
				out[i] = s.one(ctx, abort, slots, plan[i])
			}
		})
	}
	for i := range plan {
		queue <- i // blocks when the queue is full
	}
	close(queue)
	workers.Wait()
	aborted := ctx.Err() != nil || s.guardEnded() // read directly, not via the watcher
	abort()

	omitted := s.collector.Omitted()
	omitted.Merge(s.omitted)
	return Results{Checks: out, Findings: s.collector.Findings(), Omitted: omitted,
		Aborted: aborted, Internal: s.internal}, nil
}

// errorReason names a known guard failure by a fixed code. Nothing of the
// error's own text is kept, since it can carry what a remote party sent.
func errorReason(err error) string {
	for _, known := range []struct {
		err    error
		reason string
	}{
		{netguard.ErrBlocked, "destination_blocked"},
		{netguard.ErrUntrusted, "certificate_untrusted"},
		{netguard.ErrTargetBudget, "target_budget_spent"},
		{netguard.ErrQueryBudget, "dns_query_budget_spent"},
		{netguard.ErrResolver, "dns_resolver_unavailable"},
		{netguard.ErrDNS, "dns_failed"},
		{netguard.ErrTLS, "tls_handshake_failed"},
		{netguard.ErrConnect, "connect_failed"},
		{netguard.ErrHTTP, "http_no_response"},
	} {
		if errors.Is(err, known.err) {
			return known.reason
		}
	}
	return "failed"
}

type returned struct {
	result   Result
	err      error
	panicked bool
}

// one runs a planned check and decides its state. It never fails to return one.
func (s *Supervisor) one(ctx context.Context, abort context.CancelFunc, slots chan struct{}, p planner.Check) (c findings.Check) {
	c = findings.Check{ID: p.ID, Target: p.Target, Mandatory: p.Mandatory}
	end := func(state findings.State, reason string) findings.Check {
		c.State, c.Reason = state, reason
		return c
	}
	defer func() {
		// The panic value may contain input, so it is not kept.
		if recover() != nil {
			s.failed()
			abort() // ADR-0008: an internal failure aborts the run
			c = end(findings.Error, "panic")
		}
	}()
	if ctx.Err() != nil {
		return end(findings.Skipped, "cancelled")
	}
	check, ok := s.active[p.ID]
	if !ok {
		return end(findings.Skipped, "not_implemented")
	}
	// A slot is held until the check itself returns, even if the supervisor has
	// given up on it, so a check that ignores cancellation cannot be joined by
	// others beyond the limit (IG-M1D-F01). Waiting ends with the run.
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return end(findings.Skipped, "cancelled")
	}
	started := false
	defer func() {
		if !started {
			<-slots
		}
	}()
	if ctx.Err() != nil || s.guardEnded() { // select may pick either when both are ready
		return end(findings.Skipped, "cancelled")
	}
	// Taken before the handle is issued, so the hard deadline is never later than
	// the handle's own: the finalization window cannot extend authorization.
	deadline := time.Now().Add(s.CheckTimeout)
	c.Version = check.Version()
	h, err := s.Guard.Issue(p.ID, p.Target, check.Operations(p.Target)...)
	switch {
	case errors.Is(err, netguard.ErrRefused):
		return end(findings.Error, "refused")
	case err != nil:
		abort() // nothing further can be granted or recorded
		return end(findings.Error, "guard")
	}
	defer s.Guard.Release(h) // also stops whatever the check left in flight

	// A check has until CheckTimeout; its own context ends a little sooner, so
	// that one that honours it can return what it confirmed while its authority
	// still holds. Nothing is accepted after the hard deadline.
	hard, hardCancel := context.WithDeadline(ctx, deadline)
	defer hardCancel()
	cctx, cancel := context.WithDeadline(hard, deadline.Add(-min(s.CheckTimeout/5, 2*time.Second)))
	defer cancel()
	// A goroutine of its own, so that a check that ignores its context cannot
	// hold the run. Releasing its handle leaves it no way to the network.
	done := make(chan returned, 1)
	started = true
	go func() {
		defer func() { <-slots }()
		var r returned
		defer func() {
			if recover() != nil {
				r.panicked = true
			}
			done <- r
		}()
		r.result, r.err = check.Run(cctx, h, p.Target)
	}()
	var r returned
	select {
	case r = <-done:
	case <-hard.Done():
	}
	switch {
	case r.panicked:
		s.failed()
		abort()
		return end(findings.Error, "panic")
	case ctx.Err() != nil || s.guardEnded(): // the watcher may not have acted yet
		return end(findings.Error, "cancelled")
	case hard.Err() != nil || s.expired(hard):
		return end(findings.Error, "timeout")
	case s.handleFailed(h):
		// ADR-0011: a refusal fails the check, even if the check ignored it.
		return end(findings.Error, "refused")
	case r.err != nil && len(r.result.Findings) == 0:
		return end(findings.Error, errorReason(r.err))
	}
	// Returned between its own deadline and the hard one: what it confirmed is
	// kept, as a partial result; no verdict without a finding is believed.
	late := cctx.Err() != nil || s.expired(cctx)
	if late && !(len(r.result.Findings) > 0 && (r.result.State == findings.Fail || r.result.State == findings.Warning)) {
		return end(findings.Error, "timeout")
	}
	graded, ok := s.grade(c, r.result, late || r.err != nil || s.handleUnfinished(h), h)
	if !ok {
		return end(findings.Error, "invalid_result")
	}
	trial, ok := s.validate(p, r.result)
	if !ok {
		return end(findings.Error, "invalid_result")
	}
	if s.beforeCommit != nil {
		s.beforeCommit()
	}
	// The acceptance point: termination is read once more, in the same critical
	// section as the commit. A result it rejects commits nothing.
	if reason := s.commit(trial, func() string { return s.terminated(ctx, h, hard) }); reason != "" {
		return end(findings.Error, reason)
	}
	if late {
		graded.Reason = "timeout"
	}
	return graded
}

// guardEnded reads the guard's notification directly. The watcher interrupts
// checks promptly; this is what keeps a result that has already arrived from
// being believed (IG-M1D-R1-02).
func (s *Supervisor) guardEnded() bool {
	select {
	case <-s.Guard.Ended():
		return true
	default:
		return false
	}
}

func (s *Supervisor) handleFailed(h netguard.Handle) bool {
	read := netguard.Handle.Err
	if s.handleErr != nil {
		read = s.handleErr
	}
	return read(h) != nil
}

func (s *Supervisor) handleUnfinished(h netguard.Handle) bool {
	if s.unfinished != nil {
		return s.unfinished(h)
	}
	return h.Unfinished()
}

// grade decides completeness from the expected scope, what the check reported of
// it and whether anything under its handle was left unfinished. The check does
// not grade itself (IG-M2P-R2-05). false is a result that contradicts itself or
// the scope; none of its findings are then kept.
func (s *Supervisor) grade(c findings.Check, r Result, cut bool, h netguard.Handle) (findings.Check, bool) {
	var scope *Scope
	pc := planner.Check{ID: c.ID, Target: c.Target, Mandatory: c.Mandatory}
	if s.ExpectWithGuard != nil {
		scope = s.ExpectWithGuard(pc, h)
	} else if s.Expect != nil {
		scope = s.Expect(pc)
	}
	c.State, c.Reason = r.State, r.Reason
	if !findings.ValidReason(r.Reason) {
		return c, false
	}
	if scope != nil && !scope.consistent(c.ID) {
		return c, false
	}
	if r.State == findings.NotApplicable {
		if cut || scope == nil || scope.NotApplicable != r.Reason || !findings.NotApplicableFor(c.ID, r.Reason) ||
			len(r.Observations) != 0 {
			return c, false
		}
		// An absence seen on the wire needs the guard to have seen it complete:
		// failure and missing evidence are not absence.
		required := findings.NABasis(r.Reason, c.Target)
		named := slices.Clone(scope.NotApplicableBasis)
		slices.Sort(named)
		if len(named) != len(required) || len(slices.Compact(named)) != len(required) {
			return c, false
		}
		for _, member := range scope.NotApplicableBasis {
			if !slices.Contains(required, member) { // another observation is not this one's evidence
				return c, false
			}
			if outcome, ok := s.evidence(h, member); !ok || outcome != "nodata" && outcome != "nxdomain" {
				return c, false
			}
		}
		return c, true
	}
	if !findings.Verdict(r.State) {
		return c, false
	}
	c.Completeness, c.EndpointCoverage = findings.Partial, findings.Unverified
	if scope == nil {
		// Nothing says what had to be observed: no pass, and nothing complete.
		if r.State == findings.Pass {
			c.State, c.Reason = findings.Unknown, "scope_unavailable"
		}
		return c, len(r.Observations) == 0
	}
	if len(scope.Expected) == 0 { // a non-applicable scope, claimed as a verdict
		return c, false
	}
	reported := map[string]findings.Observation{}
	for _, o := range r.Observations {
		_, twice := reported[o.ID]
		if twice || !slices.Contains(scope.Expected, o.ID) || o.Status != findings.Observed && o.Status != findings.Incomplete {
			return c, false
		}
		reported[o.ID] = o
	}
	gaps, unverified := 0, 0
	for _, id := range scope.Expected {
		o, ok := reported[id]
		if !ok {
			o = findings.Observation{ID: id, Status: findings.Incomplete, Reason: "unreported"}
		}
		switch {
		case o.Status == findings.Incomplete:
			gaps++
		case !s.verified(scope, h, id):
			o.Status = findings.Reported // the check's word is not evidence
			unverified++
		}
		c.Observations = append(c.Observations, o)
	}
	for _, id := range scope.Untested {
		c.Observations = append(c.Observations, findings.Observation{ID: id, Status: findings.Untested, Reason: "sampling"})
	}
	c.Sampling, c.EndpointCoverage = scope.Sampling, findings.EndpointCoverageFor(scope.Sampling)
	switch {
	case gaps == 0 && !cut && unverified == 0:
		c.Completeness = findings.Complete
		// Every endpoint was covered only if the guard's evidence lists them all.
		if scope.PopulationKnown && scope.Sampling == "" && len(scope.Untested) == 0 && s.listsEndpoints(h, scope.Expected) {
			c.EndpointCoverage = findings.AllEndpoints
		}
	case gaps == 0 && !cut && c.State == findings.Pass:
		// An honest check with nothing to back it: no pass, and no accusation.
		c.State, c.Reason = findings.Unknown, "unverified"
	}
	return c, c.ValidObservations() // refuses a PASS that is not complete
}

// evidence is what the guard saw complete under the handle.
func (s *Supervisor) evidence(h netguard.Handle, member string) (string, bool) {
	if s.observed != nil {
		return s.observed(h, member)
	}
	return h.Observed(member)
}

// verified: the guard saw the member complete, or whoever validated the local
// inputs it was decided from says so. The check's own word is neither.
func (s *Supervisor) verified(scope *Scope, h netguard.Handle, member string) bool {
	if _, ok := s.evidence(h, member); ok {
		return true
	}
	// Local validation cannot stand in for something the guard has to have seen.
	return !networkMember(member) && scope.Verified != nil && scope.Verified(member)
}

// listsEndpoints holds a population claim to the guard's evidence: the guard must
// know the whole population, and the members must name exactly its endpoints.
func (s *Supervisor) listsEndpoints(h netguard.Handle, members []string) bool {
	known, ok := s.populationOf(h)
	if !ok || len(known) == 0 {
		return false
	}
	named := map[netip.Addr]bool{}
	for _, m := range members {
		a, ok := memberAddr(m)
		if !ok || !slices.Contains(known, a) {
			return false
		}
		named[a] = true
	}
	return len(named) == len(known)
}

// populationOf is the guard's own list of the asset's endpoints.
func (s *Supervisor) populationOf(h netguard.Handle) ([]netip.Addr, bool) {
	if s.population != nil {
		return s.population(h)
	}
	if g, ok := s.Guard.(interface {
		Population(netguard.Handle) ([]netip.Addr, bool)
	}); ok {
		return g.Population(h)
	}
	return nil, false
}

// expired reads the deadline against the clock.
func (s *Supervisor) expired(ctx context.Context) bool {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	deadline, ok := ctx.Deadline()
	return ok && !now().Before(deadline)
}

func (s *Supervisor) failed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.internal = true
}

// validate checks what a check claims of its findings, without keeping any of it.
// The collector it returns holds what would be kept.
func (s *Supervisor) validate(p planner.Check, r Result) (*findings.Collector, bool) {
	// Validity, duplicates and the per-check limit. It needs the exceptions as
	// well: an accepted finding must not be cut here as a live one.
	trial := findings.Collector{Exceptions: s.Exceptions}
	switch r.State {
	case findings.Pass, findings.Unknown:
		return &trial, len(r.Findings) == 0
	case findings.NotApplicable:
		return &trial, len(r.Findings) == 0 // the reason is judged by grade
	case findings.Fail, findings.Warning:
	default:
		return nil, false
	}
	if len(r.Findings) == 0 {
		return nil, false
	}
	for _, f := range r.Findings {
		if f.CheckID != p.ID || f.Asset.Name != p.Target {
			return nil, false
		}
		if err := trial.Add(f); err != nil && !errors.Is(err, findings.ErrOmitted) {
			return nil, false
		}
	}
	return &trial, true
}

// terminated is why a result may no longer be accepted, or "". The order is that
// of the checks made when the result arrived.
func (s *Supervisor) terminated(ctx context.Context, h netguard.Handle, hard context.Context) string {
	switch {
	case ctx.Err() != nil || s.guardEnded():
		return "cancelled"
	case hard.Err() != nil || s.expired(hard):
		return "timeout"
	case s.handleFailed(h):
		return "refused"
	}
	return ""
}

// commit is the acceptance point of a result: under the run's lock it asks
// terminated and, only if the answer is empty, adds the findings and the omission
// count. It returns the reason when it rejects. Termination that comes after it
// does not undo what it committed, and nothing here is atomic with the world
// outside the supervisor.
func (s *Supervisor) commit(trial *findings.Collector, terminated func() string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if reason := terminated(); reason != "" {
		return reason
	}
	s.omitted.Merge(trial.Omitted())
	for _, f := range trial.Findings() {
		_ = s.collector.Add(f) // over a run limit: counted by the collector
	}
	return ""
}
