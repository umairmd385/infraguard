package netguard

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"

	"github.com/miekg/dns"
)

const key = app + " A"

// held is a resolver that answers only once released, and three handles of
// different checks that may each ask the same question.
type asking struct {
	s       *server
	g       *Guard
	fs      *fakeStore
	release func()
	handles []Handle
	checks  []string
}

func holding(t *testing.T, reply func(*dns.Msg, bool) [][]byte) *asking {
	t.Helper()
	s := newServer(t)
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	s.set(func(q *dns.Msg, tcp bool) [][]byte { <-gate; return reply(q, tcp) })
	g, fs, _, _ := newGuardFor(t, withResolver(s.addr))
	w := &asking{s: s, g: g, fs: fs, release: release, checks: []string{"dns.resolution", "tls.protocols", "http.response"}}
	for _, c := range w.checks {
		w.handles = append(w.handles, issue(t, g, c, askA))
	}
	return w
}

func good() func(*dns.Msg, bool) [][]byte {
	return zone(map[string][]string{app + ". A": {aRecord}})
}

type outcome struct {
	answer Answer
	err    error
}

func (w *asking) ask(ctx context.Context, h Handle) <-chan outcome {
	out := make(chan outcome, 1)
	go func() {
		a, err := w.g.Query(ctx, h, app, "A")
		out <- outcome{a, err}
	}()
	return out
}

// await waits, bounded, until cond holds.
func await(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

func (w *asking) waiting(n int) func() bool {
	return func() bool {
		w.g.mu.Lock()
		defer w.g.mu.Unlock()
		f := w.g.flights[key]
		return f != nil && f.waiting == n
	}
}

// leadAndFollow puts the first handle's query in flight with the others joined.
func (w *asking) leadAndFollow(t *testing.T, ctxs ...context.Context) []<-chan outcome {
	t.Helper()
	out := []<-chan outcome{w.ask(ctxs[0], w.handles[0])}
	await(t, "the attempt", func() bool { return w.s.queries.Load() == 1 })
	for i := 1; i < len(ctxs); i++ {
		out = append(out, w.ask(ctxs[i], w.handles[i]))
	}
	await(t, "the followers", w.waiting(len(ctxs)-1))
	return out
}

// served lists which check was answered how, from the ledger.
func served(fs *fakeStore) map[string]string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	out := map[string]string{}
	for _, r := range fs.logged {
		if r["served"] != "" {
			out[r["check"]] += r["served"] + " " + r["name"] + " " + r["qtype"] + ";"
		}
	}
	return out
}

func (w *asking) totals() [5]int64 {
	return [5]int64{w.g.counts.logical.Load(), w.g.queries.Load(), w.g.counts.cached.Load(), w.g.counts.shared.Load(), w.g.counts.refused.Load()}
}

func bg() context.Context { return context.Background() }

func TestConcurrentMissesShareOneAttempt(t *testing.T) {
	w := holding(t, good())
	out := w.leadAndFollow(t, bg(), bg(), bg())
	w.release()
	for i, c := range out {
		if got := <-c; got.err != nil || len(got.answer.Records) != 1 || w.handles[i].Unfinished() {
			t.Errorf("%d: %+v", i, got)
		}
	}
	if n := w.s.queries.Load(); n != 1 {
		t.Errorf("%d attempts", n)
	}
	want := "shared app.example.com A;"
	if got := served(w.fs); len(got) != 2 || got["tls.protocols"] != want || got["http.response"] != want {
		t.Errorf("attribution %v", got)
	}
	if got := w.totals(); got != [5]int64{3, 1, 0, 2, 0} {
		t.Errorf("logical, physical, cached, shared, refused = %v", got)
	}
	if got := <-w.ask(bg(), w.handles[0]); got.err != nil || w.s.queries.Load() != 1 ||
		served(w.fs)["dns.resolution"] != "cache app.example.com A;" || w.totals() != [5]int64{4, 1, 1, 2, 0} {
		t.Errorf("from the cache: %v %v", got.err, w.totals())
	}
	if len(w.g.flights) != 0 {
		t.Error("a flight remains")
	}
}

func TestAFollowerLeavesOnItsOwnCancellation(t *testing.T) {
	w := holding(t, good())
	ctx, cancel := context.WithCancel(bg())
	out := w.leadAndFollow(t, bg(), ctx)
	cancel()
	select {
	case got := <-out[1]:
		if !errors.Is(got.err, context.Canceled) || !w.handles[1].Unfinished() {
			t.Errorf("%v", got.err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the follower waits for another's attempt")
	}
	w.release()
	if got := <-out[0]; got.err != nil || w.handles[0].Unfinished() {
		t.Errorf("the leader: %v", got.err)
	}
}

// A leader that stops for reasons of its own passes nothing on: the follower
// makes its own attempt, under its own authority and name.
func TestALeadersCancellationOrReleaseIsNotInherited(t *testing.T) {
	for _, how := range []string{"cancelled", "released"} {
		t.Run(how, func(t *testing.T) {
			var calls sync.Mutex
			n := 0
			first, rest := make(chan struct{}), good()
			t.Cleanup(sync.OnceFunc(func() { close(first) }))
			s := newServer(t)
			s.set(func(q *dns.Msg, tcp bool) [][]byte {
				calls.Lock()
				n++
				mine := n
				calls.Unlock()
				if mine == 1 {
					return nil // the leader's attempt is never answered
				}
				return rest(q, tcp)
			})
			g, fs, _, _ := newGuardFor(t, withResolver(s.addr))
			w := &asking{s: s, g: g, fs: fs, handles: []Handle{issue(t, g, "dns.resolution", askA), issue(t, g, "tls.protocols", askA)}}
			ctx, cancel := context.WithCancel(bg())
			defer cancel()
			out := w.leadAndFollow(t, ctx, bg())
			if how == "cancelled" {
				cancel()
			} else {
				g.Release(w.handles[0])
			}
			if got := <-out[0]; got.err == nil {
				t.Error("the leader succeeded")
			}
			got := <-out[1]
			if got.err != nil || len(got.answer.Records) != 1 || w.handles[1].Unfinished() || s.queries.Load() != 2 {
				t.Errorf("%v, %d attempts", got.err, s.queries.Load())
			}
			if served(fs)["tls.protocols"] != "" {
				t.Error("recorded as shared")
			}
		})
	}
}

// A resolver's failure is the one attempt's answer to all who waited for it. It
// is not kept: a later query asks again.
func TestAResolverFailureIsSharedAndNotKept(t *testing.T) {
	w := holding(t, func(q *dns.Msg, _ bool) [][]byte {
		m := message(q)
		m.Rcode = dns.RcodeServerFailure
		return [][]byte{pack(m)}
	})
	out := w.leadAndFollow(t, bg(), bg(), bg())
	w.release()
	for i, c := range out {
		if got := <-c; !errors.Is(got.err, ErrDNS) || !w.handles[i].Unfinished() {
			t.Errorf("%d: %v", i, got.err)
		}
	}
	if n := w.s.queries.Load(); n != 1 {
		t.Errorf("%d attempts", n)
	}
	if got := <-w.ask(bg(), w.handles[0]); !errors.Is(got.err, ErrDNS) || w.s.queries.Load() != 2 {
		t.Errorf("a failure was cached: %v", got.err)
	}
}

func TestTheQueryBudgetCountsAttemptsAndRefusals(t *testing.T) {
	w := holding(t, good())
	w.release()
	w.g.maxQueries = 1
	h := issue(t, w.g, "http.response", askA, askAAAA)
	if _, err := query(w.g, h); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := w.g.Query(bg(), h, app, "AAAA"); !errors.Is(err, ErrQueryBudget) {
			t.Fatal(err)
		}
	}
	if _, err := query(w.g, h); err != nil { // kept answers cost no attempt
		t.Fatal(err)
	}
	got := w.g.totals()
	if w.s.queries.Load() != 1 || got != (dnsTotals{logical: 5, physical: 1, cached: 1, refused: 3}) {
		t.Errorf("%d sent, %+v", w.s.queries.Load(), got)
	}
}

// An answer that cannot be put on record is not given, and nothing follows.
func TestAnUnrecordedSharedOrCachedAnswerStopsTheGuard(t *testing.T) {
	for _, how := range []string{"shared", "cache"} {
		t.Run(how, func(t *testing.T) {
			w := holding(t, good())
			w.fs.failOn = func(_ string, data map[string]string) error {
				if data["served"] == how {
					return audit.ErrRecord
				}
				return nil
			}
			var second outcome
			if how == "shared" {
				out := w.leadAndFollow(t, bg(), bg())
				w.release()
				<-out[0]
				second = <-out[1]
			} else {
				w.release()
				<-w.ask(bg(), w.handles[0])
				second = <-w.ask(bg(), w.handles[1])
			}
			if !errors.Is(second.err, audit.ErrRecord) || len(second.answer.Records) != 0 {
				t.Errorf("%+v", second)
			}
			if got := <-w.ask(bg(), w.handles[2]); got.err == nil {
				t.Error("the guard went on")
			}
		})
	}
}

func TestEachRunAsksForItself(t *testing.T) {
	s := newServer(t)
	s.set(good())
	for range 2 {
		g, _, _, _ := newGuardFor(t, withResolver(s.addr))
		if _, err := query(g, issue(t, g, "dns.resolution", askA)); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.queries.Load(); n != 2 {
		t.Errorf("%d attempts for two runs", n)
	}
}

func TestPublicationRecordsTheDNSTotals(t *testing.T) {
	s := newServer(t)
	s.set(good())
	g, fs, _, _ := newGuardFor(t, withResolver(s.addr))
	h := issue(t, g, "dns.resolution", askA)
	for range 3 {
		if _, err := query(g, h); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.Publish(findings.Report{}); err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	last := fs.logged[len(fs.logged)-1]
	if last["_type"] != "query" || last["summary"] != "dns" || last["logical"] != "3" || last["physical"] != "1" ||
		last["cached"] != "2" || last["shared"] != "0" || last["refused"] != "0" {
		t.Errorf("%v", last)
	}
}

// A kept or in-flight answer is no way round authorisation.
func TestNeitherCacheNorFlightGrantsAnything(t *testing.T) {
	w := holding(t, good())
	out := w.leadAndFollow(t, bg(), bg())
	other := issue(t, w.g, "dns.resolution", askAAAA) // not this question
	if got := <-w.ask(bg(), other); !errors.Is(got.err, ErrRefused) || len(got.answer.Records) != 0 {
		t.Errorf("while in flight: %+v", got)
	}
	w.release()
	<-out[0]
	<-out[1]
	released := w.handles[2]
	w.g.Release(released)
	for name, h := range map[string]Handle{"released": released, "zero": {}, "wrong operation": issue(t, w.g, "dns.resolution", askAAAA)} {
		if got := <-w.ask(bg(), h); !errors.Is(got.err, ErrRefused) || len(got.answer.Records) != 0 {
			t.Errorf("%s from the cache: %+v", name, got)
		}
	}
	if got := w.totals(); got[0] != 2 || got[2] != 0 {
		t.Errorf("refused calls were counted as queries: %v", got)
	}
}

// The latch stops the guard after any refused record, and would hide a path that
// ignores the error. With the latch disarmed, each path must withhold the answer
// by itself.
func TestEachServedPathWithholdsAnUnrecordedAnswer(t *testing.T) {
	for _, how := range []string{"shared", "cache"} {
		t.Run(how, func(t *testing.T) {
			w := holding(t, good())
			var none error
			w.g.broken.Store(&none)
			w.fs.failOn = func(_ string, data map[string]string) error {
				if data["served"] == how {
					return audit.ErrRecord
				}
				return nil
			}
			var second outcome
			if how == "shared" {
				out := w.leadAndFollow(t, bg(), bg())
				w.release()
				<-out[0]
				second = <-out[1]
			} else {
				w.release()
				<-w.ask(bg(), w.handles[0])
				second = <-w.ask(bg(), w.handles[1])
			}
			if !errors.Is(second.err, audit.ErrRecord) || len(second.answer.Records) != 0 {
				t.Errorf("%+v", second)
			}
		})
	}
}
