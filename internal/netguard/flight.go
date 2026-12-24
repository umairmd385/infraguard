package netguard

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"

	"github.com/miekg/dns"
)

// DNS coordination and accounting (M2-0 P10, docs/design/DNS-ACCOUNTING.md). Sharing
// saves attempts and nothing else: every caller is authorised, cancelled,
// recorded and graded under its own handle.

// dnsCounts are the run's DNS totals besides physical attempts.
type dnsCounts struct{ logical, cached, shared, refused atomic.Int64 }

type dnsTotals struct{ logical, physical, cached, shared, refused int64 }

func (g *Guard) totals() dnsTotals {
	// queries also advances on a refusal, which sends nothing.
	return dnsTotals{g.counts.logical.Load(), min(g.queries.Load(), g.maxQueries),
		g.counts.cached.Load(), g.counts.shared.Load(), g.counts.refused.Load()}
}

// recordTotals puts the totals on record. A run that can no longer take a record
// has none; they are not reconstructed.
func (g *Guard) recordTotals() {
	t := g.totals()
	if t.logical == 0 {
		return
	}
	n := func(v int64) string { return strconv.FormatInt(v, 10) }
	_ = g.record("query", map[string]string{"summary": "dns", "logical": n(t.logical), "physical": n(t.physical),
		"cached": n(t.cached), "shared": n(t.shared), "refused": n(t.refused)})
}

// flight is one query in progress. Its fields are read by others only after done
// is closed.
type flight struct {
	done    chan struct{}
	waiting int // guarded by Guard.mu
	shared  bool
	answer  Answer
	err     error
}

// lookup answers one authorised query: from what the run already has, by joining
// an identical one in progress, or by making the attempt itself. No attempt runs
// on a goroutine of its own, so none outlives its caller.
func (g *Guard) lookup(ctx context.Context, h *handle, name, typ string) (Answer, error) {
	key := name + " " + typ
	for {
		if err := g.healthy(); err != nil {
			return Answer{}, err
		}
		g.mu.Lock()
		if kept, ok := g.answers[key]; ok {
			g.mu.Unlock()
			g.counts.cached.Add(1)
			if err := g.served(h, name, typ, "cache"); err != nil {
				return Answer{}, err
			}
			return kept.clone(), nil
		}
		f := g.flights[key]
		if f == nil {
			f = &flight{done: make(chan struct{})}
			g.flights[key] = f
			g.mu.Unlock()
			return g.lead(ctx, h, f, key, name, typ)
		}
		f.waiting++
		g.mu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
			return Answer{}, ctx.Err()
		}
		if !f.shared {
			continue // it ended for reasons of its leader's own
		}
		g.counts.shared.Add(1)
		if err := g.served(h, name, typ, "shared"); err != nil {
			return Answer{}, err
		}
		return f.answer.clone(), f.err
	}
}

// lead makes the attempt for itself and whoever joins it.
func (g *Guard) lead(ctx context.Context, h *handle, f *flight, key, name, typ string) (Answer, error) {
	defer func() {
		g.mu.Lock()
		delete(g.flights, key)
		g.mu.Unlock()
		close(f.done)
	}()
	got, err := g.resolve(ctx, h, name, dns.StringToType[typ])
	// Only what the resolver did is shared: an answer, or its failure while the
	// leader was still entitled to ask. A leader's cancellation, expiry,
	// refusal, spent budget or unrecorded step says nothing to anyone else.
	switch {
	case err == nil:
		g.mu.Lock()
		g.answers[key] = got
		g.mu.Unlock()
		f.answer, f.shared = got, true
	case errors.Is(err, ErrDNS) && g.mayAct(ctx, h) == nil:
		f.err, f.shared = err, true
	}
	return got.clone(), err
}

// served records, for the handle that asked, an answer it did not fetch itself.
func (g *Guard) served(h *handle, name, typ, how string) error {
	return g.record("query", map[string]string{"check": h.check, "asset": h.asset,
		"name": clip(name), "qtype": typ, "served": how})
}
