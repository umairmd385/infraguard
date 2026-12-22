//go:build linux

package netguard

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/umairmd385/infraguard/internal/store"
)

func providerProxy(t *testing.T, providers string, data map[string][]string) (*server, *Guard, *fakeStore, Handle, *Egress, error) {
	t.Helper()
	d := newServer(t)
	d.set(zone(data))
	g, fs, _, _ := newGuardFor(t, strings.Replace(providerConfig(d.addr), "[shodan]", providers, 1))
	h := passiveIssue(t, g, "discovery.subfinder", app, "sandbox:subfinder")
	e, err := g.StartProviderEgress(t.Context(), h, sockDir(t))
	t.Cleanup(e.Close)
	return d, g, fs, h, e, err
}

func TestProviderEgressAdmitsOnlyConsentedProviders(t *testing.T) {
	_, g, fs, _, e, err := providerProxy(t, "[subfinder, shodan]", map[string][]string{
		"api.shodan.io. A": {"api.shodan.io. 60 IN A 169.254.169.254"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"search.censys.io", "crt.sh", "dns.google", "evil.example", "169.254.169.254", "x.api.shodan.io"} {
		expect(t, e, connectTo(host, 443), "403")
	}
	expect(t, e, connectTo("api.shodan.io", 80), "403")
	expect(t, e, "GET http://api.shodan.io:443/ HTTP/1.1\r\nHost: x\r\n\r\n", "405")
	if got := fs.with("qtype"); len(got) != 0 {
		t.Errorf("a refused host was resolved: %v", got)
	}
	expect(t, e, connectTo("api.shodan.io", 443), "403") // resolves to a forbidden address
	if got := fs.with("address"); len(got) != 0 {
		t.Errorf("dialled: %v", got)
	}
	if _, err := g.StartProviderEgress(t.Context(), Handle{}, sockDir(t)); !errors.Is(err, ErrRefused) {
		t.Errorf("zero handle: %v", err)
	}
	if _, _, _, _, _, err := providerProxy(t, "[subfinder]", nil); !errors.Is(err, ErrNoProviderHost) {
		t.Errorf("no provider with a host: %v", err)
	}
}

// G2: the only resolver asked is the run's, on record, and once.
func TestProviderEgressResolvesWithTheRunsResolver(t *testing.T) {
	s := newEcho(t)
	d, g, fs, h, e, err := providerProxy(t, "[subfinder, shodan]", map[string][]string{
		"api.shodan.io. A": {"api.shodan.io. 60 IN A 127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	requireIsolatedFixture(t)
	g.permit = func(a []netip.Addr) bool { return len(a) > 0 }
	g.port = s.port
	for range 2 {
		if _, _, line := ask(t, e, connectTo("api.shodan.io", 443)); !strings.Contains(line, "200") {
			t.Fatalf("got %q", line)
		}
	}
	if got := fs.sent(); len(got) != 2 { // A and AAAA
		t.Errorf("%d DNS attempts", len(got))
	}
	for _, r := range fs.with("resolver") {
		if r["_type"] == "query" && (r["resolver"] != d.addr || r["name"] != "api.shodan.io.") {
			t.Errorf("query %v", r)
		}
	}
	if got := fs.with("address"); len(got) != 4 || got[0]["check"] != "discovery.subfinder" || got[1]["outcome"] != "connected" {
		t.Errorf("connection records %v", got)
	}
	g.maxConnections = 2
	expect(t, e, connectTo("api.shodan.io", 443), "429")
	if s.accepted.Load() != 2 || !h.Unfinished() {
		t.Errorf("accepted=%d unfinished=%v", s.accepted.Load(), h.Unfinished())
	}
}

func TestProviderEgressAsksNothingItCannotRecord(t *testing.T) {
	d, _, fs, _, e, err := providerProxy(t, "[subfinder, shodan]", nil)
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan struct{}, 10)
	d.set(func(*dns.Msg, bool) [][]byte { asked <- struct{}{}; return nil })
	fs.mu.Lock()
	fs.failOn = func(_ string, data map[string]string) error {
		if data["qtype"] != "" {
			return store.ErrWrite
		}
		return nil
	}
	fs.mu.Unlock()
	for range 2 {
		if _, _, line := ask(t, e, connectTo("api.shodan.io", 443)); strings.Contains(line, "200") {
			t.Errorf("permitted: %q", line)
		}
	}
	if len(asked) != 0 || e.Context().Err() == nil {
		t.Errorf("queries=%d context=%v", len(asked), e.Context().Err())
	}
}
