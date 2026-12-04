package authz

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

func guarded(t *testing.T) (*fixture, *fakeClock, *Guard) {
	t.Helper()
	f, c := newFixture(t), newClock()
	g, err := NewGuard(t.Context(), f.mustAuthorize(c), c)
	must(t, err)
	t.Cleanup(func() { g.Cancel() })
	return f, c, g
}

// operation stands for in-flight work: it ends only when its context does.
func operation(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() {
		<-ctx.Done()
		done <- context.Cause(ctx)
	}()
	return done
}

func stopped(t *testing.T, done <-chan error, want error) {
	t.Helper()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Fatalf("operation stopped with %v, want %v", err, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("operation still running; want %v", want)
	}
}

func TestExpiryBoundary(t *testing.T) { // AT-02, AT-03
	_, c, g := guarded(t)
	op := operation(g.Context())
	c.advance(time.Hour - time.Nanosecond)
	must(t, g.Check())
	c.advance(time.Nanosecond)
	if err := g.Check(); !errors.Is(err, ErrExpired) {
		t.Fatalf("at not_after: %v", err)
	}
	stopped(t, op, ErrExpired)
}

// The deadline interrupts running work without anyone calling Check.
func TestExpiryInterruptsWithoutACheck(t *testing.T) {
	f, c := newFixture(t), newClock()
	c.advance(time.Hour - 50*time.Millisecond)
	g, err := NewGuard(t.Context(), f.mustAuthorize(c), c)
	must(t, err)
	stopped(t, operation(g.Context()), ErrExpired)
}

// Expiry is measured on the monotonic clock, so setting the wall clock back
// cannot extend a grant.
func TestClockRollbackCancels(t *testing.T) { // N22
	_, c, g := guarded(t)
	op := operation(g.Context())
	c.skew(-5 * time.Second)
	must(t, g.Check())
	c.skew(-time.Nanosecond)
	if err := g.Check(); !errors.Is(err, ErrClock) {
		t.Fatalf("rollback: %v", err)
	}
	stopped(t, op, ErrClock)
}

func TestForwardJumpAndBeforeStartCancel(t *testing.T) {
	_, c, g := guarded(t)
	c.skew(time.Minute)
	if err := g.Check(); !errors.Is(err, ErrClock) {
		t.Fatalf("jump: %v", err)
	}
	// A clock that moved between Authorize and NewGuard is caught too.
	f, c2 := newFixture(t), newClock()
	s := f.mustAuthorize(c2)
	c2.skew(-time.Hour)
	if _, err := NewGuard(t.Context(), s, c2); !errors.Is(err, ErrClock) {
		t.Fatalf("before guard: %v", err)
	}
}

func TestSnapshotExpiredBeforeGuard(t *testing.T) {
	f, c := newFixture(t), newClock()
	s := f.mustAuthorize(c)
	c.advance(2 * time.Hour)
	if _, err := NewGuard(t.Context(), s, c); !errors.Is(err, ErrExpired) {
		t.Fatalf("err = %v", err)
	}
}

func TestAnyFileChangeCancels(t *testing.T) { // AT-03, N21
	for name, mutate := range map[string]func(f *fixture){
		"revoked":            func(f *fixture) { f.change(&f.grantsBody, "reference: T-1", "reference: T-1\n    revoked: true") },
		"grant widened":      func(f *fixture) { f.change(&f.grantsBody, "10.1.0.0/24", "10.1.0.0/16") },
		"comment only":       func(f *fixture) { f.grantsBody += "# note\n"; f.flush() },
		"config edited":      func(f *fixture) { f.change(&f.configBody, "name: p", "name: q") },
		"document same size": func(f *fixture) { f.write(f.doc, "approved: no!\n") },
		"document gone":      func(f *fixture) { must(t, os.Remove(f.doc)) },
		"grants gone":        func(f *fixture) { must(t, os.Remove(f.grants)) },
		"grants unsafe":      func(f *fixture) { must(t, os.Chmod(f.grants, 0o620)) },
		"directory open":     func(f *fixture) { must(t, os.Chmod(f.dir, 0o777)) },
		"substituted file": func(f *fixture) {
			other := f.dir + "/other"
			f.write(other, f.configBody+"# older\n")
			must(t, os.Rename(other, f.config))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, g := guarded(t)
			op := operation(g.Context())
			must(t, g.Check())
			mutate(f)
			if err := g.Check(); !errors.Is(err, ErrChanged) {
				t.Fatalf("Check = %v", err)
			}
			stopped(t, op, ErrChanged)
		})
	}
}

func TestCancelledGuardStaysCancelled(t *testing.T) {
	f, _, g := guarded(t)
	original := f.grantsBody
	f.grantsBody += "# edit\n"
	f.flush()
	if g.Check() == nil {
		t.Fatal("change not seen")
	}
	f.grantsBody = original
	f.flush()
	if err := g.Check(); !errors.Is(err, ErrChanged) || g.Context().Err() == nil {
		t.Fatalf("restored files revived the guard: %v", err)
	}
}

func TestCancelInterfaces(t *testing.T) {
	_, _, g := guarded(t)
	op := operation(g.Context())
	g.Cancel()
	stopped(t, op, ErrCancelled)
	if err := g.Check(); !errors.Is(err, ErrCancelled) {
		t.Fatalf("Check = %v", err)
	}

	f, c := newFixture(t), newClock()
	parent, stop := context.WithCancel(t.Context())
	g2, err := NewGuard(parent, f.mustAuthorize(c), c)
	must(t, err)
	stop()
	if g2.Check() == nil || g2.Context().Err() == nil {
		t.Fatal("parent cancellation ignored")
	}
}

func TestWatchCancelsAndNeverSleepsPastExpiry(t *testing.T) {
	f, c, g := guarded(t)
	finished := make(chan struct{})
	go func() { g.Watch(); close(finished) }()
	c.tick <- c.Wall() // one healthy tick
	c.advance(time.Hour - 200*time.Millisecond)
	c.tick <- c.Wall()
	// Edit only once the watcher is waiting again, or its previous check races
	// with the edit and may end the run before the next tick is sent.
	c.waitFor(t, 3)
	f.grantsBody += "# edit\n"
	f.flush()
	c.tick <- c.Wall()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not stop")
	}
	if !errors.Is(context.Cause(g.Context()), ErrChanged) {
		t.Fatalf("cause %v", context.Cause(g.Context()))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting[0] != time.Second || c.waiting[len(c.waiting)-1] != 200*time.Millisecond {
		t.Fatalf("waits %v", c.waiting)
	}
}

// waitFor blocks until After has been called n times.
func (c *fakeClock) waitFor(t *testing.T, n int) {
	t.Helper()
	for range 2000 {
		c.mu.Lock()
		got := len(c.waiting)
		c.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("watcher is not waiting")
}

type panicking struct{ *fakeClock }

func (panicking) After(time.Duration) <-chan time.Time { panic("boom") }

func TestWatchPanicCancels(t *testing.T) {
	f, c := newFixture(t), newClock()
	g, err := NewGuard(t.Context(), f.mustAuthorize(c), panicking{c})
	must(t, err)
	g.Watch()
	if !errors.Is(context.Cause(g.Context()), ErrInternal) {
		t.Fatalf("cause %v", context.Cause(g.Context()))
	}
}

func TestConcurrentRunsDoNotShareAuthorization(t *testing.T) {
	fa, _, a := guarded(t)
	_, _, b := guarded(t)
	if a.snapshot.RunID() == b.snapshot.RunID() {
		t.Fatal("run ids collide")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_ = a.Check()
				if err := b.Check(); err != nil {
					t.Errorf("run b affected: %v", err)
					return
				}
			}
		}()
	}
	fa.grantsBody += "# edit\n"
	fa.write(fa.grants, fa.grantsBody)
	wg.Wait()
	if a.Check() == nil || b.Check() != nil {
		t.Fatal("cancellation is not isolated")
	}
}

func TestSystemClockAdvances(t *testing.T) {
	c := SystemClock()
	before := c.Mono()
	<-c.After(time.Millisecond)
	if c.Mono() <= before || c.Wall().IsZero() {
		t.Fatal("system clock does not advance")
	}
}

// Within the drift tolerance a wall clock set back must still not extend the
// grant: the monotonic deadline decides.
func TestSmallRollbackCannotExtendExpiry(t *testing.T) {
	_, c, g := guarded(t)
	c.advance(time.Hour)
	c.skew(-2 * time.Second)
	if err := g.Check(); !errors.Is(err, ErrExpired) {
		t.Fatalf("err = %v, want expired", err)
	}
}
