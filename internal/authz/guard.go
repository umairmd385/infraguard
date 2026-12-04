package authz

import (
	"context"
	"errors"
	"sync"
	"time"

	"example.invalid/infraguard/internal/safefile"
)

// Causes of cancellation, available from context.Cause.
var (
	ErrExpired   = errors.New("authorization expired")
	ErrChanged   = errors.New("an authorization file changed or became unreadable")
	ErrClock     = errors.New("clock anomaly")
	ErrCancelled = errors.New("run cancelled")
	ErrInternal  = errors.New("authorization watcher failed")
	errNoRun     = errors.New("no authorization snapshot")
)

const (
	interval = time.Second
	maxDrift = 5 * time.Second
)

// Clock supplies wall time, monotonic time and timers.
type Clock interface {
	Wall() time.Time
	Mono() time.Duration
	After(time.Duration) <-chan time.Time
}

type systemClock struct{ origin time.Time }

// SystemClock is the host clock. Its monotonic reading does not advance during
// suspend, so a suspended run is cancelled as a clock anomaly.
func SystemClock() Clock { return systemClock{time.Now()} }

// Wall strips the monotonic reading so that clock changes are visible.
func (systemClock) Wall() time.Time                        { return time.Now().Round(0) }
func (c systemClock) Mono() time.Duration                  { return time.Since(c.origin) }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Guard binds operations to a snapshot. Once cancelled it never recovers.
type Guard struct {
	mu       sync.Mutex
	snapshot *Snapshot
	clock    Clock
	ctx      context.Context
	cancel   context.CancelCauseFunc
	stop     context.CancelFunc
}

// NewGuard checks the snapshot is still true and returns its guard. Every
// operation of the run must derive its context from Context.
func NewGuard(parent context.Context, s *Snapshot, clock Clock) (*Guard, error) {
	if !s.valid() {
		return nil, errNoRun
	}
	ctx, cancel := context.WithCancelCause(parent)
	g := &Guard{snapshot: s, clock: clock, ctx: ctx, cancel: cancel, stop: func() {}}
	if left, ok := g.remaining(); ok {
		// A timer of its own interrupts work even if no check is running.
		g.ctx, g.stop = context.WithDeadlineCause(ctx, time.Now().Add(left), ErrExpired)
	}
	if err := g.Check(); err != nil {
		g.stop()
		return nil, err
	}
	return g, nil
}

// remaining is the time left on the monotonic clock.
func (g *Guard) remaining() (time.Duration, bool) {
	s := g.snapshot
	if s.notAfter.IsZero() {
		return 0, false
	}
	return s.notAfter.Sub(s.wall0) - (g.clock.Mono() - s.mono0), true
}

// Context is cancelled, with a cause, when authorization ends.
func (g *Guard) Context() context.Context { return g.ctx }

// Cancel ends the run.
func (g *Guard) Cancel() { g.end(ErrCancelled) }

func (g *Guard) end(cause error) {
	g.cancel(cause)
	g.stop()
}

// Check must succeed before each operation, and again before its result is
// used: results arriving after a failure are discarded by the caller.
func (g *Guard) Check() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() == nil {
		if err := g.evaluate(); err != nil {
			g.end(err)
		}
	}
	if g.ctx.Err() != nil {
		return context.Cause(g.ctx)
	}
	return nil
}

func (g *Guard) evaluate() error {
	s := g.snapshot
	wall, mono := g.clock.Wall(), g.clock.Mono()
	if left, ok := g.remaining(); ok && left <= 0 {
		return ErrExpired
	}
	drift := wall.Sub(s.wall0) - (mono - s.mono0)
	if drift > maxDrift || drift < -maxDrift {
		return ErrClock
	}
	if !s.notAfter.IsZero() {
		if !wall.Before(s.notAfter) {
			return ErrExpired
		}
		if wall.Before(s.notBefore.Add(-maxDrift)) {
			return ErrClock
		}
	}
	for _, f := range s.files {
		data, err := safefile.Read(f.path, f.max)
		if err != nil || digest(data) != f.digest {
			return ErrChanged
		}
	}
	return nil
}

// Watch checks every second, and at the expiry instant, until cancelled. It is
// meant to run in its own goroutine.
func (g *Guard) Watch() {
	defer func() {
		if recover() != nil {
			g.end(ErrInternal)
		}
	}()
	for g.ctx.Err() == nil {
		wait := interval
		if left, ok := g.remaining(); ok && left < wait {
			wait = max(left, 0)
		}
		select {
		case <-g.ctx.Done():
			return
		case <-g.clock.After(wait):
			_ = g.Check()
		}
	}
}
