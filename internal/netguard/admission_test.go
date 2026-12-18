package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
)

// P3-R1 H02: from the moment an append has failed, nothing is admitted, even
// before the guard has finished acting on the failure. The barriers hold the
// failed append at exactly that point.

type held struct {
	ledger
	armed            atomic.Bool
	failed, released chan struct{}
	attempts         atomic.Int32 // appends reaching the ledger after the failed one
}

func hold(g *Guard) *held {
	l := &held{ledger: g.store, failed: make(chan struct{}), released: make(chan struct{})}
	g.store = l
	return l
}

func (l *held) Audit(typ string, data map[string]string) error {
	if l.armed.Load() {
		if typ == "handle" {
			close(l.failed)
			<-l.released
			return audit.ErrRecord
		}
		select {
		case <-l.failed:
			l.attempts.Add(1)
		default:
		}
	}
	return l.ledger.Audit(typ, data)
}

// fail starts an operation whose record is refused and returns once the append
// has failed; the returned function lets the guard learn of it.
func (l *held) fail(t *testing.T, g *Guard) (release func()) {
	t.Helper()
	done := make(chan error, 1)
	l.armed.Store(true)
	go func() {
		_, err := g.Issue("http.response", app, webOps...)
		done <- err
	}()
	<-l.failed
	return func() {
		close(l.released)
		if err := <-done; !errors.Is(err, audit.ErrRecord) {
			t.Errorf("the failing operation: %v", err)
		}
	}
}

const settle = 300 * time.Millisecond // far longer than a loopback connect

// An action whose intent is on file but which has not left yet.
func TestNothingLeavesOnceAnAppendHasFailed(t *testing.T) {
	requireIsolatedFixture(t)
	s := newTarget(t, 1, reply(ok))
	g, _, h := reaching(t, s)
	l := hold(g)
	atDial, dial := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	g.permit = func([]netip.Addr) bool {
		if calls.Add(1) == 2 { // 1: the pinned answer; 2: at the connect
			close(atDial)
			<-dial
		}
		return true
	}
	got := make(chan error, 1)
	go func() { _, err := get(g, h); got <- err }()
	<-atDial
	release := l.fail(t, g)
	close(dial)
	time.Sleep(settle)
	if n := s.accepted.Load(); n != 0 {
		t.Errorf("%d connections left while the failure was being recorded", n)
	}
	release()
	if err := <-got; err == nil {
		t.Error("the request succeeded")
	}
	if n := s.accepted.Load(); n != 0 {
		t.Errorf("%d connections", n)
	}
}

// A new action: its intent must not even reach the ledger.
func TestNoIntentFollowsAFailedAppend(t *testing.T) {
	s := newTarget(t, 1, reply(ok))
	g, _, h := reaching(t, s)
	l := hold(g)
	release := l.fail(t, g)
	got := make(chan error, 4)
	for range cap(got) {
		go func() { _, err := get(g, h); got <- err }()
	}
	time.Sleep(settle)
	release()
	for range cap(got) {
		if err := <-got; err == nil {
			t.Error("a request succeeded")
		}
	}
	if n := l.attempts.Load(); n != 0 {
		t.Errorf("%d records were attempted after the failed one", n)
	}
	if n := s.accepted.Load(); n != 0 {
		t.Errorf("%d connections", n)
	}
}

// Actions already admitted are interrupted at once and give no result.
func TestAdmittedActionsAreCancelledAndNotBelieved(t *testing.T) {
	var arrived sync.WaitGroup
	const n = 4
	arrived.Add(n)
	answer := make(chan struct{})
	s := newTarget(t, 1, func(c net.Conn) {
		arrived.Done()
		<-answer
		reply(ok)(c)
	})
	g, _, h := reaching(t, s)
	l := hold(g)
	type result struct {
		status int
		err    error
	}
	got := make(chan result, n)
	for range n {
		go func() {
			r, err := g.Get(context.Background(), h, loopback)
			got <- result{r.Status, err}
		}()
	}
	arrived.Wait()
	l.fail(t, g)()
	defer close(answer)
	deadline := time.After(2 * time.Second) // the operation timeout is far longer
	for range n {
		select {
		case r := <-got:
			if r.err == nil || r.status != 0 {
				t.Errorf("believed: %+v", r)
			}
		case <-deadline:
			t.Fatal("an admitted request was not cancelled")
		}
	}
	// their outcomes stay unknown: nothing is written after the failed append
	if n := l.attempts.Load(); n != 0 {
		t.Errorf("%d records were attempted after the failed one", n)
	}
}
