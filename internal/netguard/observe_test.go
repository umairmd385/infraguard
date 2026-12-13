package netguard

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"example.invalid/infraguard/internal/audit"

	"github.com/miekg/dns"
)

func resolve(g *Guard, h Handle) (Resolution, error) { return g.Resolve(context.Background(), h) }

func withZone(t *testing.T, data map[string][]string) (*server, *Guard, *fakeStore, Handle) {
	t.Helper()
	s, g, fs, h := resolving(t)
	s.set(zone(data))
	return s, g, fs, h
}

// Absence is an answer; a failure is an error. They are never the same.
func TestResolveSeparatesAbsenceFromFailure(t *testing.T) {
	for name, c := range map[string]struct {
		data      map[string][]string
		a, aaaa   string
		addresses []string
		aliases   []string
	}{
		"both families": {map[string][]string{app + ". A": {aRecord}, app + ". AAAA": {app + ". 60 IN AAAA 2606:4700::1"}}, "answer", "answer", []string{"93.184.216.34", "2606:4700::1"}, nil},
		"one family":    {map[string][]string{app + ". A": {aRecord}}, "answer", "nodata", []string{"93.184.216.34"}, nil},
		"no address":    {map[string][]string{}, "nodata", "nodata", nil, nil},
		"alias":         {map[string][]string{app + ". A": {app + ". 60 IN CNAME t.example.net.", "t.example.net. 60 IN A 93.184.216.34"}}, "answer", "nodata", []string{"93.184.216.34"}, []string{"t.example.net"}},
	} {
		_, g, _, h := withZone(t, c.data)
		got, err := resolve(g, h)
		var want []netip.Addr
		for _, a := range c.addresses {
			want = append(want, netip.MustParseAddr(a))
		}
		if err != nil || got.A.Outcome != c.a || got.AAAA.Outcome != c.aaaa || !slices.Equal(got.Addresses, want) ||
			!slices.Equal(got.Aliases, c.aliases) || len(got.Blocked) != 0 || got.Name != app || h.Unfinished() {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	// a name that does not exist is absence too
	s, g, _, h := resolving(t)
	s.set(func(q *dns.Msg, _ bool) [][]byte {
		m := message(q)
		m.Rcode = dns.RcodeNameError
		return [][]byte{pack(m)}
	})
	got, err := resolve(g, h)
	if err != nil || got.A.Outcome != "nxdomain" || got.AAAA.Outcome != "nxdomain" || len(got.Addresses) != 0 || h.Unfinished() {
		t.Errorf("nxdomain: %+v %v", got, err)
	}
	// a failed family is not absence, and what did complete stays on record
	s, g, _, h = resolving(t)
	s.set(func(q *dns.Msg, _ bool) [][]byte {
		m := message(q, aRecord)
		if q.Question[0].Qtype == dns.TypeAAAA {
			m = message(q)
			m.Rcode = dns.RcodeServerFailure
		}
		return [][]byte{pack(m)}
	})
	got, err = resolve(g, h)
	if !errors.Is(err, ErrDNS) || len(got.Addresses) != 0 || got.A.Outcome != "" || !h.Unfinished() {
		t.Errorf("servfail: %+v %v", got, err)
	}
	if o, ok := h.Observed(askA); !ok || o != "answer" {
		t.Errorf("the completed A query: %q %v", o, ok)
	}
	if o, ok := h.Observed(askAAAA); ok {
		t.Errorf("the failed AAAA query is evidence: %q", o)
	}
}

func TestResolveReportsBlockedAddressesAndKeepsAddressesRefused(t *testing.T) {
	_, g, fs, h := withZone(t, map[string][]string{app + ". A": {aRecord, app + ". 60 IN A 10.0.0.1"}})
	got, err := resolve(g, h)
	if err != nil || len(got.Addresses) != 0 || !slices.Equal(got.Blocked, []netip.Addr{netip.MustParseAddr("10.0.0.1")}) ||
		!slices.Contains(fs.log(), "blocked ") {
		t.Fatalf("%+v %v %v", got, err, fs.log())
	}
	if addrs, err := g.Addresses(context.Background(), h); addrs != nil || !errors.Is(err, ErrBlocked) {
		t.Errorf("the destinations are no less refused: %v %v", addrs, err)
	}
	if known, ok := g.Population(h); ok || known != nil {
		t.Errorf("a blocked target has no usable population: %v %v", known, ok)
	}
}

func TestOnlyACompletedOperationLeavesEvidence(t *testing.T) {
	s, g, _, h := resolving(t)
	s.set(zone(map[string][]string{app + ". A": {aRecord}}))
	if _, ok := h.Observed(askA); ok {
		t.Fatal("evidence before anything ran")
	}
	if _, ok := (Handle{}).Observed(askA); ok {
		t.Error("the zero handle")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Query(cancelled, h, app, "A"); err == nil {
		t.Fatal("ran")
	}
	if _, ok := h.Observed(askA); ok {
		t.Error("an abandoned query is evidence")
	}
	if _, err := query(g, h); err != nil {
		t.Fatal(err)
	}
	if o, ok := h.Observed(askA); !ok || o != "answer" {
		t.Errorf("%q %v", o, ok)
	}
	other := issue(t, g, "tls.protocols", askA)
	if _, ok := other.Observed(askA); ok {
		t.Error("one handle's evidence is another's")
	}
	g.Release(h)
	if _, err := query(g, h); err == nil {
		t.Fatal("a released handle asked")
	}
	if o, ok := h.Observed(askA); !ok || o != "answer" {
		t.Error("evidence of what completed is lost with the handle")
	}
}

func TestReturnedObservationsCannotChangeTheGuard(t *testing.T) {
	_, g, _, h := withZone(t, map[string][]string{app + ". A": {aRecord, app + ". 60 IN A 93.184.216.35"}})
	first, err := resolve(g, h)
	if err != nil || len(first.Addresses) != 2 {
		t.Fatal(err)
	}
	want := slices.Clone(first.Addresses)
	first.Addresses[0] = netip.MustParseAddr("10.9.9.9")
	first.Aliases = append(first.Aliases, "x")
	again, _ := resolve(g, h)
	if !slices.Equal(again.Addresses, want) || len(again.Aliases) != 0 {
		t.Errorf("%+v", again)
	}
	pop, ok := g.Population(h)
	if !ok || !slices.Equal(pop, want) {
		t.Fatalf("%v %v", pop, ok)
	}
	pop[0] = netip.MustParseAddr("10.9.9.9")
	if pop2, _ := g.Population(h); !slices.Equal(pop2, want) {
		t.Errorf("%v", pop2)
	}
}

func TestPopulationIsKnownOnlyFromBothFamiliesAndPermittedAddresses(t *testing.T) {
	_, g, _, h := withZone(t, map[string][]string{app + ". A": {aRecord}})
	if _, ok := g.Population(h); ok {
		t.Error("known before anything was asked")
	}
	if _, err := query(g, h); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.Population(h); ok {
		t.Error("known from one family")
	}
	if _, err := resolve(g, h); err != nil {
		t.Fatal(err)
	}
	if pop, ok := g.Population(h); !ok || !slices.Equal(pop, []netip.Addr{netip.MustParseAddr("93.184.216.34")}) {
		t.Errorf("%v %v", pop, ok)
	}
	narrow := issue(t, g, "tls.protocols", askA) // may not ask for AAAA
	if _, ok := g.Population(narrow); ok {
		t.Error("a handle that could not have asked both")
	}
	if _, ok := g.Population(Handle{}); ok {
		t.Error("the zero handle")
	}
	// no address at all is a known absence, not a population
	_, g, _, h = withZone(t, map[string][]string{})
	if _, err := resolve(g, h); err != nil {
		t.Fatal(err)
	}
	if pop, ok := g.Population(h); ok || pop != nil {
		t.Errorf("%v %v", pop, ok)
	}
}

func TestAliasNamesAreCodesNotRemoteText(t *testing.T) {
	s, g, _, h := resolving(t)
	s.set(func(q *dns.Msg, _ bool) [][]byte {
		m := message(q)
		if q.Question[0].Qtype != dns.TypeA {
			return [][]byte{pack(m)}
		}
		target := "a!b.example.net."
		m.Answer = []dns.RR{
			&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: target},
			&dns.A{Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{93, 184, 216, 34}},
		}
		return [][]byte{pack(m)}
	})
	got, err := resolve(g, h)
	if !errors.Is(err, ErrDNS) || len(got.Aliases) != 0 || len(got.Addresses) != 0 {
		t.Errorf("%+v %v", got, err)
	}
}

// A record that cannot be written ends the guard; nothing is returned.
func TestResolveNeedsItsBlockedRecord(t *testing.T) {
	_, g, fs, h := withZone(t, map[string][]string{app + ". A": {app + ". 60 IN A 10.0.0.1"}})
	fs.failOn = func(typ string, _ map[string]string) error {
		if typ == "blocked" {
			return audit.ErrRecord
		}
		return nil
	}
	got, err := resolve(g, h)
	if !errors.Is(err, audit.ErrRecord) || len(got.Blocked) != 0 {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := query(g, h); err == nil {
		t.Error("the guard went on")
	}
}

// Handshakes and requests leave evidence only when they completed.
func TestTLSAndHTTPOperationsLeaveEvidenceWhenTheyComplete(t *testing.T) {
	requireIsolatedFixture(t)
	s := newTarget(t, 1, reply(ok))
	g, _, h := reaching(t, s)
	at := loopback.String()
	if _, err := g.Handshake(context.Background(), h, loopback); err != nil {
		t.Fatal(err)
	}
	if _, err := g.HandshakeAt(context.Background(), h, loopback, 0x0303); err != nil {
		t.Fatal(err)
	}
	if _, err := get(g, h); err != nil {
		t.Fatal(err)
	}
	for member, want := range map[string]string{"tls:" + at: "verified", "tls:" + at + ":1.2": "accepted", "http:" + at: "200"} {
		if got, ok := h.Observed(member); !ok || got != want {
			t.Errorf("%s: %q %v", member, got, ok)
		}
	}
	if _, ok := h.Observed("tls:" + at + ":1.3"); ok {
		t.Error("a version never probed")
	}
	// a request that failed is no observation of the endpoint
	bad := newTarget(t, 1, reply("nonsense\r\n\r\n"))
	g2, _, h2 := reaching(t, bad)
	if _, err := get(g2, h2); err == nil {
		t.Fatal("answered")
	}
	if _, ok := h2.Observed("http:" + at); ok {
		t.Error("an invalid response is evidence")
	}
}

// F1: the guard says when it recorded a member complete, and only then.
func TestEvidenceIsStampedByTheGuardWhenItCompletes(t *testing.T) {
	s, g, _, h := resolving(t)
	s.set(zone(map[string][]string{app + ". A": {aRecord}}))
	if _, ok := h.ObservedAt(askA); ok {
		t.Fatal("a time before anything ran")
	}
	before := time.Now()
	if _, err := query(g, h); err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	at, ok := h.ObservedAt(askA)
	if !ok || at.Before(before) || at.After(after) {
		t.Errorf("%v %v not within [%v, %v]", at, ok, before, after)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Query(cancelled, h, app, "AAAA"); err == nil {
		t.Fatal("ran")
	}
	if _, ok := h.ObservedAt(askAAAA); ok {
		t.Error("an abandoned query has a time")
	}
	if _, ok := (Handle{}).ObservedAt(askA); ok {
		t.Error("the zero handle")
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := query(g, h); err != nil { // answered again, from what the run kept
		t.Fatal(err)
	}
	if again, _ := h.ObservedAt(askA); !again.Equal(at) {
		t.Error("the time moved when the member completed again")
	}
}
