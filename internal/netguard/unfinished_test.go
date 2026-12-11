package netguard

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// P9, IG-M2-P3R1-L02: the guard, not the check, says whether every operation of
// a handle finished.
func TestAnOperationThatDoesNotFinishMarksItsHandle(t *testing.T) {
	g, _, _, _ := newGuard(t)
	h := issue(t, g, "tls.protocols", "tcp:443")
	if h.Unfinished() {
		t.Fatal("marked before anything ran")
	}
	if _, err := act(g, h, "tcp:443"); err != nil || h.Unfinished() {
		t.Fatal(err)
	}
	_, err := perform(context.Background(), g, h, "tcp:443", func(context.Context) (int, error) { return 0, errors.New("x") })
	if err == nil || !h.Unfinished() {
		t.Fatal("a failed operation was not noted")
	}
	if _, err := act(g, h, "tcp:443"); err != nil || !h.Unfinished() {
		t.Fatal("a later success cleared it", err)
	}
	other := issue(t, g, "dns.resolution", "dns:app.example.com:A")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Query(cancelled, other, app, "A"); err == nil || !other.Unfinished() {
		t.Fatal("an abandoned query was not noted")
	}
	if !(Handle{}).Unfinished() {
		t.Error("the zero handle")
	}
}

// A destination refused after both lookups succeeded is not a finished
// observation either.
func TestARefusedDestinationMarksItsHandle(t *testing.T) {
	requireIsolatedFixture(t)
	d := newServer(t)
	d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
	g, _, _, _ := newGuardFor(t, withResolver(d.addr))
	g.permit = func([]netip.Addr) bool { return false }
	h := issue(t, g, "http.response", webOps...)
	if _, err := g.Addresses(context.Background(), h); !errors.Is(err, ErrBlocked) || !h.Unfinished() {
		t.Fatal(err)
	}
}
