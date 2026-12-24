package engine

import (
	"context"
	"sync/atomic"

	"github.com/umairmd385/infraguard/internal/findings"
)

// Isolation gives the checks that run outside the Supervisor its two
// guarantees: a panic becomes ERROR panic and aborts the run, and a check that
// was cancelled, timed out or left work unfinished is never PASS or complete.
type Isolation struct {
	ctx      context.Context
	abort    context.CancelFunc
	panicked atomic.Bool
}

// NewIsolation returns the isolation of one run and the context its checks use,
// which ends with ctx or with the first panic. Call Close when the run is done.
func NewIsolation(ctx context.Context) (*Isolation, context.Context) {
	ctx, abort := context.WithCancel(ctx)
	return &Isolation{ctx: ctx, abort: abort}, ctx
}

// Close releases the context.
func (i *Isolation) Close() { i.abort() }

// Panicked reports that a check panicked: Results.Internal.
func (i *Isolation) Panicked() bool { return i.panicked.Load() }

// Held is what a check has taken and what says whether it finished.
type Held struct {
	Context    context.Context // the check's own deadline, if it has one
	Unfinished func() bool     // netguard.Handle.Unfinished, if it has a handle
	release    []func()
}

// Defer runs f after the check has been graded, last first, also on a panic.
func (h *Held) Defer(f func()) { h.release = append(h.release, f) }

// Check runs one planned check and always returns a result for it. The findings
// of a check that panicked are dropped.
func (i *Isolation) Check(id, target string, run func(*Held) (findings.Check, []findings.Finding)) (c findings.Check, found []findings.Finding) {
	held := &Held{}
	defer func() {
		// The panic value may contain input, so it is not kept.
		broke := recover() != nil
		for n := len(held.release) - 1; n >= 0; n-- {
			func() {
				defer func() { broke = recover() != nil || broke }()
				held.release[n]()
			}()
		}
		if broke {
			i.panicked.Store(true)
			i.abort()
			c, found = findings.Check{ID: id, Version: "1", Target: target, State: findings.Error, Reason: "panic"}, nil
		}
	}()
	c, found = run(held)
	switch {
	case i.ctx.Err() != nil:
		c = cutShort(c, "cancelled")
	case held.Context != nil && held.Context.Err() != nil:
		c = cutShort(c, "timeout")
	case held.Unfinished != nil && held.Unfinished():
		c = cutShort(c, "failed")
	}
	return c, found
}

// cutShort regrades a result of a check that did not finish. What was found
// stays found, as a partial result; nothing else is believed.
func cutShort(c findings.Check, reason string) findings.Check {
	switch c.State {
	case findings.Pass, findings.NotApplicable:
		return findings.Check{ID: c.ID, Version: c.Version, Target: c.Target, Mandatory: c.Mandatory,
			State: findings.Error, Reason: reason}
	case findings.Fail, findings.Warning:
		c.Completeness = findings.Partial
		if c.EndpointCoverage == findings.AllEndpoints {
			c.EndpointCoverage = findings.Unverified
		}
		if c.Reason == "" {
			c.Reason = reason
		}
	}
	return c
}
