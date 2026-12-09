package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// ADR-0010: NXDOMAIN, an empty answer and each failure are distinct, recorded outcomes.
func TestEveryDNSOutcomeIsRecordedDistinctly(t *testing.T) {
	for want, c := range map[string]struct {
		rcode   int
		records []string
	}{
		"answer": {dns.RcodeSuccess, []string{aRecord}}, "nodata": {dns.RcodeSuccess, nil},
		"nxdomain": {dns.RcodeNameError, nil}, "servfail": {dns.RcodeServerFailure, nil}, "refused": {dns.RcodeRefused, nil},
	} {
		s, g, fs, h := resolving(t)
		s.set(func(q *dns.Msg, _ bool) [][]byte {
			m := message(q, c.records...)
			m.Rcode = c.rcode
			return [][]byte{pack(m)}
		})
		_, _ = query(g, h)
		if got := fs.results(); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: recorded %v", want, got)
		}
	}
}

// ADR-0011: an expired handle is rejected, logged, and fails its check.
func TestExpiredHandleIsRefusedAndRecorded(t *testing.T) {
	g, fs, _, _ := newGuard(t)
	h := issue(t, g, "tls.protocols", "tcp:443")
	h.h.deadline = time.Now().Add(-time.Second)
	before := len(fs.log())
	ran, err := act(g, h, "tcp:443")
	if ran || !errors.Is(err, ErrRefused) || !errors.Is(h.Err(), ErrRefused) {
		t.Errorf("ran=%v err=%v handle=%v", ran, err, h.Err())
	}
	if got := fs.log()[before:]; !slices.Equal(got, []string{"blocked tcp:443"}) {
		t.Errorf("recorded %v", got)
	}
}

// N41: a reply from another source port is not an answer.
func TestReplyFromAnotherSourceIsIgnored(t *testing.T) {
	listen := func() net.PacketConn {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	real, other := listen(), listen()
	go func() {
		buf := make([]byte, 4096)
		n, from, err := real.ReadFrom(buf)
		q := new(dns.Msg)
		if err != nil || q.Unpack(buf[:n]) != nil {
			return
		}
		_, _ = other.WriteTo(pack(message(q, app+". 60 IN A 10.0.0.1")), from)
		time.Sleep(50 * time.Millisecond)
		_, _ = real.WriteTo(pack(message(q, aRecord)), from)
	}()
	g, _, _, _ := newGuardFor(t, withResolver(real.LocalAddr().String()))
	got, err := query(g, issue(t, g, "http.response", askA))
	if err != nil || len(got.Records) != 1 || got.Records[0].Value != "93.184.216.34" {
		t.Fatalf("%+v %v", got, err)
	}
}

// Concurrent first resolutions must all see one answer, whatever the resolver says.
func TestConcurrentFirstResolutionPinsOneAnswer(t *testing.T) {
	s, g, _, h := resolving(t)
	var n int
	s.set(func(q *dns.Msg, _ bool) [][]byte {
		if q.Question[0].Qtype != dns.TypeA {
			return [][]byte{pack(message(q))}
		}
		n++ // serialised by the server
		return [][]byte{pack(message(q, app+". 60 IN A 93.184.216."+string(rune('0'+n%10))))}
	})
	var wg sync.WaitGroup
	got := make([][]netip.Addr, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if got[i], err = g.Addresses(context.Background(), h); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for _, a := range got[1:] {
		if !slices.Equal(a, got[0]) {
			t.Fatalf("different destinations: %v", got)
		}
	}
}

func TestHostileResponsesAreRefusedAndTheConnectionClosed(t *testing.T) {
	for name, text := range map[string]string{
		"conflicting length":  "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
		"control in name":     "HTTP/1.1 200 OK\r\nA\x00B: c\r\n\r\n",
		"status not a number": "HTTP/1.1 abc\r\n\r\n",
		"four digit status":   "HTTP/1.1 2000 OK\r\n\r\n",
		"never finished":      "HTTP/1.1 200 OK\r\nA: b\r\n",
	} {
		closed := make(chan struct{})
		web := newTarget(t, 1, func(c net.Conn) {
			reply(text)(c)
			if name == "never finished" {
				return // the server closes instead
			}
			_, _ = c.Read(make([]byte, 1))
			close(closed)
		})
		g, _, h := reaching(t, web)
		if got, err := get(g, h); !errors.Is(err, ErrHTTP) {
			t.Errorf("%s: %+v %v", name, got, err)
			continue
		}
		if name != "never finished" {
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Errorf("%s: connection left open", name)
			}
		}
	}
	// An upgrade is reported as a response; nothing further is spoken.
	web := newTarget(t, 1, reply("HTTP/1.1 101 Switching\r\nUpgrade: x\r\n\r\n"+strings.Repeat("z", 100)))
	g, _, h := reaching(t, web)
	if got, err := get(g, h); err != nil || got.Status != 101 {
		t.Errorf("upgrade: %+v %v", got, err)
	}
}

func TestSlowHeadersEndAtTheOperationTimeout(t *testing.T) {
	web := newTarget(t, 1, func(c net.Conn) {
		for range 100 {
			if _, err := c.Write([]byte("H")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	d := newServer(t)
	d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
	g, _, _, _ := newGuardFor(t, strings.Replace(withResolver(d.addr), "dns_timeout: 1s", "dns_timeout: 1s, operation_timeout: 1s", 1))
	requireIsolatedFixture(t)
	g.permit, g.port, g.roots = func([]netip.Addr) bool { return true }, web.port, web.roots
	h := issue(t, g, "http.response", webOps...)
	start := time.Now()
	if _, err := get(g, h); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}
