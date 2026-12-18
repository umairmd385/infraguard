//go:build linux

package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/store"
)

// unrecorded refuses chosen records of the real ledger with an error that does
// not end the storage by itself.
type unrecorded struct {
	ledger
	refuse func(data map[string]string) bool
}

func (u *unrecorded) Audit(typ string, data map[string]string) error {
	if u.refuse != nil && u.refuse(data) {
		return audit.ErrRecord
	}
	return u.ledger.Audit(typ, data)
}

// P3-I05 on the wire: what actually leaves when the intent or the outcome of
// each action cannot be recorded, and that nothing leaves afterwards. Run by
// scripts/qualification/packet-capture.sh, with the production destination
// policy, port and rates.
func TestQualifyPacketsFailStop(t *testing.T) {
	if os.Getenv("INFRAGUARD_PACKET") != "1" {
		t.Skip("run scripts/qualification/packet-capture.sh")
	}
	requireIsolatedFixture(t)
	allowed := netip.MustParseAddr("93.184.216.34")
	web := newTarget(t, 1, reply(ok), netip.AddrPortFrom(allowed, 443).String())
	d := newServer(t)
	d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A " + allowed.String()}}))
	resolver := netip.MustParseAddrPort(d.addr).Port()
	wire := startCapture(t)
	// left counts what the guard itself put on the wire.
	left := func() (queries, syns, data int) {
		for _, p := range wire.take() {
			switch {
			case p.proto == unix.IPPROTO_UDP && p.to == resolver:
				queries++
			case p.proto == unix.IPPROTO_TCP && p.to == 443:
				if p.flags&0x12 == 0x02 {
					syns++
				}
				data += p.data
			}
		}
		return
	}
	full := 0 // payload bytes of a whole request, measured first
	for i, c := range []struct {
		action, phase string
		syns, gets    int
		payload       string // none, handshake (less than a request) or whole
	}{
		{"", "", 1, 1, "whole"},
		{"tcp", "intent", 0, 0, "none"},
		{"tcp", "outcome", 1, 0, "none"},
		{"tls", "intent", 1, 0, "none"},
		{"tls", "outcome", 1, 0, "handshake"},
		{"http", "intent", 1, 0, "handshake"},
		{"http", "outcome", 1, 1, "whole"},
	} {
		name := strings.TrimSpace(c.action + " " + c.phase + " refused")
		run, _ := newRun(t, withResolver(d.addr))
		g, err := Open(run, "/reports/failstop"+string(rune('a'+i)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		g.roots = web.roots
		led := &unrecorded{ledger: g.store}
		g.store = led
		h := issue(t, g, "http.response", webOps...)
		left()
		if c.action != "" {
			led.refuse = func(data map[string]string) bool {
				return data["action"] == c.action && (data["outcome"] == "") == (c.phase == "intent")
			}
		}
		before := strings.Count(web.requests(), "GET ")
		_, err = g.Get(context.Background(), h, allowed)
		if (c.action == "") != (err == nil) || c.action != "" && !errors.Is(err, audit.ErrRecord) {
			t.Fatalf("%s: %v", name, err)
		}
		_, syns, data := left()
		gets := strings.Count(web.requests(), "GET ") - before
		t.Logf("%s: %d SYN, %d payload bytes, %d requests received", name, syns, data, gets)
		if c.action == "" {
			full = data
		}
		wrong := syns != c.syns || gets != c.gets
		switch c.payload {
		case "none":
			wrong = wrong || data != 0
		case "handshake":
			wrong = wrong || data == 0 || data > full-80 // the request alone is longer than 80 bytes
		}
		if wrong {
			t.Errorf("%s: %d SYN, %d payload bytes (whole request %d), %d requests", name, syns, data, full, gets)
		}
		if c.action != "" {
			led.refuse = nil // the storage works again; the guard must stay stopped
			if _, err := g.Get(context.Background(), h, allowed); err == nil {
				t.Errorf("%s: a later request succeeded", name)
			}
			if _, err := g.Query(context.Background(), h, app, "A"); err == nil {
				t.Errorf("%s: a later query succeeded", name)
			}
			if q, s, n := left(); q+s+n != 0 {
				t.Errorf("%s: afterwards %d queries, %d SYN, %d bytes left", name, q, s, n)
			}
			// P3-R1 H01: nor may the run be published as anything but aborted
			if _, err := g.Publish(completed(stored{g: g, id: run.RunID()})); !errors.Is(err, store.ErrNotComplete) {
				t.Errorf("%s: complete publication: %v", name, err)
			}
		}
		g.Close()
	}

	// P3-R1 H02: while a failed append is still being acted on, a concurrent
	// request puts nothing on the wire.
	run, _ := newRun(t, withResolver(d.addr))
	g, err := Open(run, "/reports/concurrent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.roots = web.roots
	h := issue(t, g, "http.response", webOps...)
	if _, err := g.Addresses(context.Background(), h); err != nil { // pinned before the failure
		t.Fatal(err)
	}
	l := hold(g)
	left()
	release := l.fail(t, g)
	got := make(chan error, 1)
	go func() { _, err := g.Get(context.Background(), h, allowed); got <- err }()
	time.Sleep(settle)
	release()
	if err := <-got; err == nil {
		t.Error("the concurrent request succeeded")
	}
	q, syns, data := left()
	t.Logf("concurrent with a failing append: %d queries, %d SYN, %d payload bytes", q, syns, data)
	if q+syns+data != 0 {
		t.Errorf("concurrent: %d queries, %d SYN, %d bytes left", q, syns, data)
	}
}

// P4 on the wire, with the production destination policy, port and rates: one
// connection per probe, and no application data whatever the certificate. The
// peer counts what it decrypts after each handshake.
func TestQualifyPacketsHandshake(t *testing.T) {
	if os.Getenv("INFRAGUARD_PACKET") != "1" {
		t.Skip("run scripts/qualification/packet-capture.sh")
	}
	requireIsolatedFixture(t)
	allowed := netip.MustParseAddr("93.184.216.34")
	cert, roots := certFor(t, app, time.Now().Add(time.Hour))
	web := tlsPeer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10},
		roots, netip.AddrPortFrom(allowed, 443).String())
	d := newServer(t)
	d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A " + allowed.String()}}))
	wire := startCapture(t)
	left := func() (syns, data int) {
		for _, p := range wire.take() {
			if p.proto == unix.IPPROTO_TCP && p.to == 443 {
				if p.flags&0x12 == 0x02 {
					syns++
				}
				data += p.data
			}
		}
		return
	}
	for name, c := range map[string]struct {
		roots *x509.CertPool
		want  Verification
	}{"trusted": {roots, Verified}, "untrusted": {x509.NewCertPool(), Untrusted}} {
		run, _ := newRun(t, withResolver(d.addr))
		g, err := Open(run, "/reports/handshake-"+name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		g.roots = c.roots
		h := issue(t, g, "http.response", webOps...)
		left()
		for _, v := range versions {
			got, err := g.HandshakeAt(context.Background(), h, allowed, v)
			if err != nil || got.Negotiation != Accepted || got.Verification != c.want {
				t.Fatalf("%s %x: %+v %v", name, v, got, err)
			}
			time.Sleep(200 * time.Millisecond)
			syns, data := left()
			t.Logf("%s %s: %d SYN, %d handshake payload bytes, %d application bytes at the peer", name, tls.VersionName(v), syns, data, web.data.Load())
			if syns != 1 || data == 0 || web.data.Load() != 0 {
				t.Errorf("%s %x: %d SYN, %d bytes, %d application bytes", name, v, syns, data, web.data.Load())
			}
		}
	}
	if web.accepted.Load() != 8 || web.closed.Load() != 8 {
		t.Errorf("accepted %d, closed %d", web.accepted.Load(), web.closed.Load())
	}
}
