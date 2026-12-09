package netguard

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
)

// IG-M1C-F01: there is one expiry decision. A handle that is found expired at
// any boundary is refused, recorded as "blocked expired" and fails its check;
// the action does not run, or its result is not released.
func TestExpiryAtEachBoundaryIsRefusedRecordedAndFailsTheCheck(t *testing.T) {
	boundaries := map[string]func(g *Guard, fs *fakeStore, h Handle) (ran bool, err error){
		// While the intent is being recorded, before the action starts.
		"during the intent audit": func(g *Guard, fs *fakeStore, h Handle) (bool, error) {
			fired := false
			fs.slow = func(d map[string]string) {
				if d["operation"] == "tcp:443" && !fired {
					fired = true
					expire(g, h)
				}
			}
			return act(g, h, "tcp:443")
		},
		// While the action is in flight, so that its result would be released.
		"after the action": func(g *Guard, _ *fakeStore, h Handle) (bool, error) {
			ran := false
			_, err := perform(context.Background(), g, h, "tcp:443", func(context.Context) (int, error) {
				ran = true
				expire(g, h)
				return 1, nil
			})
			return ran, err
		},
		// Before something leaves: the check made just before a send.
		"before a send": func(g *Guard, _ *fakeStore, h Handle) (bool, error) {
			expire(g, h)
			return false, g.mayAct(context.Background(), h.h)
		},
	}
	for name, run := range boundaries {
		t.Run(name, func(t *testing.T) {
			g, fs, _, _ := newGuard(t)
			h := issue(t, g, "tls.protocols", "tcp:443")
			ran, err := run(g, fs, h)
			if !errors.Is(err, ErrRefused) || !errors.Is(h.Err(), ErrRefused) {
				t.Errorf("ran=%v err=%v handle=%v", ran, err, h.Err())
			}
			if name != "after the action" && ran {
				t.Errorf("the action ran")
			}
			blocked := 0
			for _, r := range fs.log() {
				if r == "blocked expired" {
					blocked++
				}
			}
			if blocked != 1 {
				t.Errorf("%d expired refusals recorded, want 1: %v", blocked, slices.Clone(fs.log()))
			}
		})
	}
}

// lateDeadline is a context whose n-th Err() call finds the handle's deadline
// passed: the handle expires at that moment and the context reports a deadline,
// as a timer firing between two checks would.
type lateDeadline struct {
	context.Context
	g     *Guard
	h     Handle
	n     int32
	calls atomic.Int32
}

func (c *lateDeadline) Err() error {
	if c.calls.Add(1) == c.n {
		expire(c.g, c.h)
		return context.DeadlineExceeded
	}
	return nil
}

// IG-M1C-F01 (review of 2ffcb66): when a context reports a deadline, the handle's
// expiry is decided after that, so that the deadline cannot be returned without
// the expired refusal being recorded and the check failed.
func TestDeadlineSeenBeforeTheExpiryDecisionIsStillAccountedFor(t *testing.T) {
	cases := map[string]struct {
		n   int32
		run func(g *Guard, h Handle, ctx context.Context) error
	}{
		"before a send": {1, func(g *Guard, h Handle, ctx context.Context) error { return g.mayAct(ctx, h.h) }},
		"before the action": {1, func(g *Guard, h Handle, ctx context.Context) error {
			_, err := perform(ctx, g, h, "tcp:443", func(context.Context) (int, error) { return 1, nil })
			return err
		}},
		"after the action": {2, func(g *Guard, h Handle, ctx context.Context) error {
			_, err := perform(ctx, g, h, "tcp:443", func(context.Context) (int, error) { return 1, nil })
			return err
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			g, fs, _, _ := newGuard(t)
			h := issue(t, g, "tls.protocols", "tcp:443")
			err := c.run(g, h, &lateDeadline{Context: context.Background(), g: g, h: h, n: c.n})
			if err == nil || !errors.Is(h.Err(), ErrRefused) {
				t.Errorf("err=%v handle=%v", err, h.Err())
			}
			blocked := 0
			for _, r := range fs.log() {
				if r == "blocked expired" {
					blocked++
				}
			}
			if blocked != 1 {
				t.Errorf("%d expired refusals recorded, want 1: %v", blocked, fs.log())
			}
		})
	}
}
