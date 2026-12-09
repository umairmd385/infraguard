package netguard

import (
	"context"
	"errors"
	"slices"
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
