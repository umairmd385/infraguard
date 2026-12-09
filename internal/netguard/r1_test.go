package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// IG-M1C-IR-01: a released or failed handle keeps no authority to start or
// continue a network action.

// start runs f and, after it has had time to block, calls stop. f must then
// return at once, refused.
func stopped(t *testing.T, f func() error, stop func()) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	time.Sleep(200 * time.Millisecond)
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, ErrRefused) {
			t.Errorf("after the handle ended: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("still running 500 ms after the handle ended")
		<-done
	}
}

func TestReleaseWhileWaitingForARateSlotSendsNothing(t *testing.T) {
	t.Run("dns", func(t *testing.T) {
		s, g, _, h := resolving(t)
		s.set(zone(map[string][]string{app + ". A": {aRecord}}))
		g.rates.dns = 1
		if _, err := query(g, h); err != nil {
			t.Fatal(err)
		}
		stopped(t, func() error { _, err := g.Query(context.Background(), h, app, "AAAA"); return err },
			func() { g.Release(h) })
		time.Sleep(time.Second)
		if n := s.queries.Load(); n != 1 {
			t.Errorf("%d queries", n)
		}
	})
	for name, slow := range map[string]func(*rates){
		"tcp": func(r *rates) { r.tcp = 1 }, "http": func(r *rates) { r.http = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			web := newTarget(t, 1, reply(ok))
			g, _, h := reaching(t, web)
			slow(&g.rates)
			if _, err := get(g, h); err != nil {
				t.Fatal(err)
			}
			first := web.requests()
			stopped(t, func() error { _, err := get(g, h); return err }, func() { g.Release(h) })
			time.Sleep(time.Second)
			if name == "tcp" && web.accepted.Load() != 1 {
				t.Errorf("%d connections", web.accepted.Load())
			}
			if got := web.requests(); got != first && got != first+"|" {
				t.Errorf("a second request left: %q", got)
			}
		})
	}
}

// silent accepts, counts what it is sent and never answers.
type silent struct {
	port   uint16
	bytes  atomic.Int64
	closed chan struct{}
}

func newSilent(t *testing.T) *silent {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &silent{port: netip.MustParseAddrPort(l.Addr().String()).Port(), closed: make(chan struct{}, 8)}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					s.bytes.Add(int64(n))
					if err != nil {
						s.closed <- struct{}{}
						return
					}
				}
			}()
		}
	}()
	return s
}

func handshaking(t *testing.T) (*silent, *Guard, *fakeStore, Handle, string) {
	t.Helper()
	s := newSilent(t)
	d := newServer(t)
	d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
	g, fs, _, path := newGuardFor(t, withResolver(d.addr))
	requireIsolatedFixture(t)
	g.permit = func([]netip.Addr) bool { return true }
	g.port = s.port
	return s, g, fs, issue(t, g, "http.response", webOps...), path
}

func TestReleaseDuringAHandshakeClosesTheSocket(t *testing.T) {
	s, g, _, h, _ := handshaking(t)
	stopped(t, func() error { _, err := g.Handshake(context.Background(), h, loopback); return err },
		func() { g.Release(h) })
	select {
	case <-s.closed:
	case <-time.After(time.Second):
		t.Error("the socket stayed open")
	}
}

func TestMisuseCancelsWhatTheHandleHasInFlightAndNothingElse(t *testing.T) {
	s, g, _, h, _ := handshaking(t)
	other := issue(t, g, "http.response", webOps...)
	still := make(chan error, 1)
	go func() { _, err := g.Handshake(context.Background(), other, loopback); still <- err }()
	stopped(t, func() error { _, err := g.Handshake(context.Background(), h, loopback); return err },
		func() { _, _ = act(g, h, "tcp:22") })
	<-s.closed
	select {
	case err := <-still:
		t.Errorf("the other handle was stopped too: %v", err)
	case <-time.After(100 * time.Millisecond):
		g.Release(other)
		<-still
	}
}

// IG-M1C-IR-01 and 03: what changes during the durable audit write is seen
// before anything is sent.
func TestNothingIsSentIfAuthorityEndsDuringTheAuditWrite(t *testing.T) {
	ends := map[string]func(*Guard, Handle, string){
		"released": func(g *Guard, h Handle, _ string) { g.Release(h) },
		"revoked":  func(_ *Guard, _ Handle, path string) { _ = os.WriteFile(path, []byte("changed"), 0o600) },
	}
	for how, end := range ends {
		for _, network := range []string{"udp", "tcp"} {
			t.Run("dns "+network+" "+how, func(t *testing.T) {
				s := newServer(t)
				s.set(func(q *dns.Msg, tcp bool) [][]byte {
					m := message(q)
					m.Truncated = !tcp
					return [][]byte{pack(m)}
				})
				g, fs, _, path := newGuardFor(t, withResolver(s.addr))
				h := issue(t, g, "http.response", askA)
				fs.slow = func(d map[string]string) {
					if d["transport"] == network && d["outcome"] == "" {
						end(g, h, path)
					}
				}
				if _, err := query(g, h); err == nil {
					t.Error("no error")
				}
				time.Sleep(100 * time.Millisecond)
				want := map[string]int32{"udp": 0, "tcp": 1}[network]
				if n := s.queries.Load(); n != want {
					t.Errorf("%d queries, want %d", n, want)
				}
				if n := s.accepts.Load(); n != 0 {
					t.Errorf("%d TCP connections to the resolver", n)
				}
			})
		}
		for when, outcome := range map[string]string{"connect": "", "client hello": "connected"} {
			t.Run(when+" "+how, func(t *testing.T) {
				s, g, fs, h, path := handshaking(t)
				fs.slow = func(d map[string]string) {
					if d["address"] != "" && d["outcome"] == outcome {
						end(g, h, path)
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if _, err := g.Handshake(ctx, h, loopback); err == nil {
					t.Error("no error")
				}
				time.Sleep(100 * time.Millisecond)
				if n := s.bytes.Load(); n != 0 {
					t.Errorf("%d bytes sent", n)
				}
			})
		}
	}
}

// IG-M1C-IR-02: an alias owner holding address data is contradictory.
func TestAliasWithAddressDataIsRefused(t *testing.T) {
	const (
		toT = app + ". 60 IN CNAME t.example.net."
		toM = app + ". 60 IN CNAME m.example.net."
		mT  = "m.example.net. 60 IN CNAME t.example.net."
		tA  = "t.example.net. 60 IN A 93.184.216.34"
	)
	for name, records := range map[string][]string{
		"forbidden A beside the alias":    {toT, app + ". 60 IN A 10.0.0.1", tA},
		"permitted A beside the alias":    {app + ". 60 IN A 93.184.216.34", toT, tA},
		"AAAA beside the alias":           {toT, app + ". 60 IN AAAA ::1", tA},
		"at an intermediate alias":        {toM, mT, "m.example.net. 60 IN A 10.0.0.1", tA},
		"AAAA at an intermediate alias":   {toM, mT, "m.example.net. 60 IN AAAA fd00::1", tA},
		"alias and address, no target":    {toT, app + ". 60 IN A 93.184.216.34"},
		"case differs between the owners": {toT, "APP.example.com. 60 IN A 10.0.0.1", tA},
	} {
		for _, typ := range []string{"A", "AAAA", "CNAME"} {
			if typ == "CNAME" && strings.Contains(name, "intermediate") {
				continue // a CNAME query does not follow the chain that far
			}
			s := newServer(t)
			s.set(func(q *dns.Msg, _ bool) [][]byte { return [][]byte{pack(message(q, records...))} })
			g, _, _, _ := newGuardFor(t, withResolver(s.addr))
			check := "http.response"
			if typ == "CNAME" {
				check = "dns.resolution"
			}
			h := issue(t, g, check, "dns:"+app+":"+typ)
			for range 2 { // not pinned: asked again
				if got, err := g.Query(context.Background(), h, app, typ); !errors.Is(err, ErrDNS) {
					t.Errorf("%s %s: %+v %v", name, typ, got, err)
				}
			}
			if s.queries.Load() != 2 {
				t.Errorf("%s %s: %d queries", name, typ, s.queries.Load())
			}
		}
	}
}

func TestUnrelatedRecordsBesideAnAliasChainStillIgnored(t *testing.T) {
	s, g, _, h := resolving(t)
	s.set(func(q *dns.Msg, _ bool) [][]byte {
		m := message(q, app+". 60 IN CNAME t.example.net.", "t.example.net. 60 IN A 93.184.216.34",
			"unrelated.example.net. 60 IN A 10.0.0.1")
		extra, _ := dns.NewRR(app + ". 60 IN A 10.0.0.2")
		m.Extra, m.Ns = append(m.Extra, extra), append(m.Ns, extra)
		return [][]byte{pack(m)}
	})
	got, err := query(g, h)
	if err != nil || len(got.Records) != 1 || got.Records[0].Value != "93.184.216.34" {
		t.Fatalf("%+v %v", got, err)
	}
}

// IG-M1C-IR-04: the ledger never says "answer" for a reply that gave none.
func TestRecordedDNSOutcomeMatchesWhatWasAccepted(t *testing.T) {
	const toT = app + ". 60 IN CNAME t.example.net."
	for name, c := range map[string]struct {
		first, then []string
		want        []string
	}{
		"another name": {first: []string{"other.example.net. 60 IN A 93.184.216.34"}, want: []string{"nodata"}},
		"another type": {first: []string{app + ". 60 IN TXT \"x\""}, want: []string{"nodata"}},
		"alias only":   {first: []string{toT}, then: []string{"t.example.net. 60 IN A 93.184.216.34"}, want: []string{"alias", "answer"}},
		"alias, empty": {first: []string{toT}, want: []string{"alias", "nodata"}},
		"loop":         {first: []string{toT, "t.example.net. 60 IN CNAME " + app + "."}, want: []string{"invalid"}},
		"loop later":   {first: []string{toT}, then: []string{"t.example.net. 60 IN CNAME " + app + "."}, want: []string{"alias", "invalid"}},
		"two aliases":  {first: []string{toT, app + ". 60 IN CNAME u.example.net."}, want: []string{"invalid"}},
		"contradicts":  {first: []string{toT, aRecord}, want: []string{"invalid"}},
	} {
		s, g, fs, h := resolving(t)
		var n atomic.Int32
		s.set(func(q *dns.Msg, _ bool) [][]byte {
			if n.Add(1) == 1 {
				return [][]byte{pack(message(q, c.first...))}
			}
			return [][]byte{pack(message(q, c.then...))}
		})
		_, _ = query(g, h)
		if got := fs.results(); !slices.Equal(got, c.want) {
			t.Errorf("%s: recorded %v, want %v", name, got, c.want)
		}
	}
}

func TestNoUsableDNSReplyIsRecordedAsSuch(t *testing.T) {
	for want, reply := range map[string]func(*dns.Msg, bool) [][]byte{
		"timeout": func(*dns.Msg, bool) [][]byte { return nil },
		"invalid": func(q *dns.Msg, _ bool) [][]byte {
			var records []string
			for i := range maxRecords + 1 {
				records = append(records, app+". 60 IN A 93.184.216."+strconv.Itoa(i%250))
			}
			m := message(q, records...)
			m.Compress = true
			return [][]byte{pack(m)}
		},
	} {
		s, g, fs, h := resolving(t)
		s.set(reply)
		_, _ = query(g, h)
		if got := fs.results(); len(got) == 0 || got[0] != want {
			t.Errorf("%s: recorded %v", want, got)
		}
	}
}

// The check before each send asks about the handle itself, not only the run:
// cancellation alone is not relied on.
func TestTheCheckBeforeSendingRefusesAnEndedHandle(t *testing.T) {
	g, _, _, _ := newGuard(t)
	released := issue(t, g, "tls.protocols", "tcp:443")
	failed := issue(t, g, "tls.protocols", "tcp:443")
	open := issue(t, g, "tls.protocols", "tcp:443")
	g.Release(released)
	_, _ = act(g, failed, "tcp:22")
	for name, h := range map[string]Handle{"released": released, "failed": failed} {
		if err := g.mayAct(context.Background(), h.h); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := g.mayAct(context.Background(), open.h); err != nil {
		t.Errorf("open: %v", err)
	}
}
