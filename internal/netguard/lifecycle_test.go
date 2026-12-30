package netguard

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/store"
)

// settled waits for the goroutine count to return to at most want.
func settled(want int) bool {
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if runtime.NumGoroutine() <= want {
			return true
		}
	}
	return false
}

// A guard whose first record cannot be written is not returned, closes its
// storage and leaves no watcher behind.
func TestGuardThatCannotStartLeavesNothingRunning(t *testing.T) {
	run, _ := newRun(t, withResolver(unusedResolver))
	fs := &fakeStore{fail: store.ErrWrite}
	old := createStore
	createStore = func(parent context.Context, _, _ string) (ledger, error) {
		fs.ctx, fs.cancel = context.WithCancel(parent)
		return fs, nil
	}
	t.Cleanup(func() { createStore = old })
	before := runtime.NumGoroutine()
	for range 20 {
		if g, err := Open(run, "unused"); g != nil || !errors.Is(err, store.ErrWrite) {
			t.Fatalf("g=%v err=%v", g, err)
		}
		if fs.ctx.Err() == nil {
			t.Fatal("storage left open")
		}
	}
	if !settled(before) {
		t.Errorf("%d goroutines, started with %d", runtime.NumGoroutine(), before)
	}
}

// Nothing is created for a run that has already ended.
func TestEndedRunOpensNoStorage(t *testing.T) {
	run, _ := newRun(t, withResolver(unusedResolver))
	old := createStore
	createStore = func(context.Context, string, string) (ledger, error) {
		t.Error("storage created")
		return nil, store.ErrWrite
	}
	t.Cleanup(func() { createStore = old })
	run.Cancel()
	if g, err := Open(run, "unused"); g != nil || !errors.Is(err, authz.ErrCancelled) {
		t.Fatalf("g=%v err=%v", g, err)
	}
}

// Close ends the watcher before it returns, in bounded time, and may be repeated.
func TestCloseEndsTheWatcherAndCanBeRepeated(t *testing.T) {
	before := runtime.NumGoroutine()
	g, _, _, _ := newGuard(t)
	started := time.Now()
	g.Close()
	g.Close()
	if took := time.Since(started); took > time.Second {
		t.Errorf("closing took %s", took)
	}
	// The run's own goroutines, if any, end with the test.
	if !settled(before + 1) {
		t.Errorf("%d goroutines, started with %d", runtime.NumGoroutine(), before)
	}
	if _, err := g.Issue("tls.protocols", app, "tcp:443"); err == nil {
		t.Error("issued after close")
	}
}
