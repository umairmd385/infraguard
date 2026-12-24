package engine

import (
	"context"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestIsolatedCheckThatDidNotFinishNeverPasses(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	pass := findings.Check{ID: "x", Version: "1", Target: "a", State: findings.Pass, Completeness: findings.Complete}
	for name, c := range map[string]struct {
		run    context.Context
		set    func(*Held)
		reason string
	}{
		"cancelled":        {ended, func(*Held) {}, "cancelled"},
		"timeout":          {context.Background(), func(h *Held) { h.Context = ended }, "timeout"},
		"unfinished":       {context.Background(), func(h *Held) { h.Unfinished = func() bool { return true } }, "failed"},
		"panic":            {context.Background(), func(*Held) { panic("x") }, "panic"},
		"panic on release": {context.Background(), func(h *Held) { h.Defer(func() { panic("x") }) }, "panic"},
	} {
		iso, _ := NewIsolation(c.run)
		got, _ := iso.Check("x", "a", func(h *Held) (findings.Check, []findings.Finding) {
			c.set(h)
			return pass, nil
		})
		iso.Close()
		if got.State != findings.Error || got.Reason != c.reason || got.Completeness != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
