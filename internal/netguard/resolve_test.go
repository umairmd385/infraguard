package netguard

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/umairmd385/infraguard/internal/store"
)

// server is a loopback resolver on one port, UDP and TCP.
type server struct {
	addr    string
	queries atomic.Int32
	accepts atomic.Int32 // TCP connections
	mu      sync.Mutex
	handler func(q *dns.Msg, tcp bool) [][]byte // datagrams to send back
}

func (s *server) set(h func(*dns.Msg, bool) [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handler = h
}

func (s *server) handle(raw []byte, tcp bool) [][]byte {
	q := new(dns.Msg)
	if q.Unpack(raw) != nil {
		return nil
	}
	s.queries.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handler(q, tcp)
}

func newServer(t *testing.T) *server {
	t.Helper()
	// The port free for UDP may be taken for TCP: try another.
	var pc net.PacketConn
	var l net.Listener
	var err error
	for range 20 {
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close(); _ = l.Close() })
	s := &server{addr: pc.LocalAddr().String(), handler: func(*dns.Msg, bool) [][]byte { return nil }}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, out := range s.handle(buf[:n], false) {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			go func() {
				defer c.Close()
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				raw := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				for _, out := range s.handle(raw, true) {
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
				}
				_, _ = io.Copy(io.Discard, c) // hold open until the client leaves
			}()
		}
	}()
	return s
}

func message(q *dns.Msg, records ...string) *dns.Msg {
	m := new(dns.Msg).SetReply(q)
	for _, s := range records {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func pack(m *dns.Msg) []byte {
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

// zone answers by "name type"; anything else is an empty answer.
func zone(data map[string][]string) func(*dns.Msg, bool) [][]byte {
	return func(q *dns.Msg, _ bool) [][]byte {
		return [][]byte{pack(message(q, data[q.Question[0].Name+" "+dns.TypeToString[q.Question[0].Qtype]]...))}
	}
}

const (
	aRecord = app + ". 60 IN A 93.184.216.34"
	askA    = "dns:app.example.com:A"
	askAAAA = "dns:app.example.com:AAAA"
)

func resolving(t *testing.T) (*server, *Guard, *fakeStore, Handle) {
	t.Helper()
	s := newServer(t)
	g, fs, _, _ := newGuardFor(t, withResolver(s.addr))
	return s, g, fs, issue(t, g, "http.response", askA, askAAAA, "tcp:443")
}

func query(g *Guard, h Handle) (Answer, error) { return g.Query(context.Background(), h, app, "A") }

func TestQueryOutcomes(t *testing.T) {
	for name, c := range map[string]struct {
		rcode   int
		records []string
		outcome string
	}{
		"answer":   {dns.RcodeSuccess, []string{aRecord}, "answer"},
		"empty":    {dns.RcodeSuccess, nil, "nodata"},
		"nxdomain": {dns.RcodeNameError, nil, "nxdomain"},
		"servfail": {dns.RcodeServerFailure, nil, ""},
		"refused":  {dns.RcodeRefused, nil, ""},
	} {
		s, g, _, h := resolving(t)
		s.set(func(q *dns.Msg, _ bool) [][]byte {
			m := message(q, c.records...)
			m.Rcode = c.rcode
			return [][]byte{pack(m)}
		})
		got, err := query(g, h)
		if c.outcome == "" {
			if !errors.Is(err, ErrDNS) {
				t.Errorf("%s: %v %v", name, got, err)
			}
		} else if err != nil || got.Outcome != c.outcome || len(got.Records) != len(c.records) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestTruncatedReplyIsRetriedOverTCPOnTheSamePort(t *testing.T) { // N41, N42
	s, g, fs, h := resolving(t)
	s.set(func(q *dns.Msg, tcp bool) [][]byte {
		if tcp {
			return [][]byte{pack(message(q, aRecord))}
		}
		m := message(q, app+". 60 IN A 10.0.0.1") // must be discarded
		m.Truncated = true
		return [][]byte{pack(m)}
	})
	got, err := query(g, h)
	if err != nil || len(got.Records) != 1 || got.Records[0].Value != "93.184.216.34" || s.queries.Load() != 2 {
		t.Fatalf("%+v %v queries=%d", got, err, s.queries.Load())
	}
	if n := fs.sent(); !slices.Equal(n, []string{"udp", "tcp"}) {
		t.Errorf("audited transports %v", n)
	}
}

func TestPinnedAnswersDoNotChange(t *testing.T) { // AT-08
	s, g, _, h := resolving(t)
	s.set(zone(map[string][]string{app + ". A": {aRecord}}))
	first, err := g.Addresses(context.Background(), h)
	if err != nil || !slices.Equal(first, []netip.Addr{netip.MustParseAddr("93.184.216.34")}) {
		t.Fatal(first, err)
	}
	sent := s.queries.Load()
	s.set(zone(map[string][]string{app + ". A": {app + ". 0 IN A 127.0.0.1"}}))
	other := issue(t, g, "tls.protocols", askA, askAAAA)
	again, err := g.Addresses(context.Background(), other)
	if err != nil || !slices.Equal(again, first) || s.queries.Load() != sent {
		t.Fatalf("%v %v queries %d -> %d", again, err, sent, s.queries.Load())
	}
}

func TestOneForbiddenOrFailedFamilyBlocksTheTarget(t *testing.T) { // AT-07
	for name, aaaa := range map[string]string{"loopback": "::1", "metadata": "fd00:ec2::254", "mapped": "::ffff:127.0.0.1"} {
		s, g, fs, h := resolving(t)
		s.set(zone(map[string][]string{app + ". A": {aRecord}, app + ". AAAA": {app + ". 60 IN AAAA " + aaaa}}))
		got, err := g.Addresses(context.Background(), h)
		if got != nil || !errors.Is(err, ErrBlocked) || !slices.Contains(fs.log(), "blocked ") {
			t.Errorf("%s: %v %v %v", name, got, err, fs.log())
		}
	}
	s, g, _, h := resolving(t)
	s.set(func(q *dns.Msg, tcp bool) [][]byte {
		m := message(q, aRecord)
		if q.Question[0].Qtype == dns.TypeAAAA {
			m = message(q)
			m.Rcode = dns.RcodeServerFailure
		}
		return [][]byte{pack(m)}
	})
	if got, err := g.Addresses(context.Background(), h); got != nil || !errors.Is(err, ErrDNS) {
		t.Errorf("one family failed: %v %v", got, err)
	}
	s2, g2, _, h2 := resolving(t)
	s2.set(zone(nil))
	if got, err := g2.Addresses(context.Background(), h2); got != nil || !errors.Is(err, ErrDNS) {
		t.Errorf("no addresses: %v %v", got, err)
	}
}

func TestBadRepliesYieldNothingAndAreWaitedPast(t *testing.T) { // N41
	bad := map[string]func(*dns.Msg) []byte{
		"id": func(q *dns.Msg) []byte { m := message(q, aRecord); m.Id++; return pack(m) },
		"name": func(q *dns.Msg) []byte {
			m := message(q, aRecord)
			m.Question[0].Name = "x.example.com."
			return pack(m)
		},
		"type": func(q *dns.Msg) []byte { m := message(q, aRecord); m.Question[0].Qtype = dns.TypeMX; return pack(m) },
		"class": func(q *dns.Msg) []byte {
			m := message(q, aRecord)
			m.Question[0].Qclass = dns.ClassCHAOS
			return pack(m)
		},
		"query":  func(q *dns.Msg) []byte { m := message(q, aRecord); m.Response = false; return pack(m) },
		"opcode": func(q *dns.Msg) []byte { m := message(q, aRecord); m.Opcode = dns.OpcodeNotify; return pack(m) },
		"question": func(q *dns.Msg) []byte {
			m := message(q, aRecord)
			m.Question = append(m.Question, m.Question[0])
			return pack(m)
		},
		"garbage":  func(*dns.Msg) []byte { return []byte("nonsense") },
		"cut":      func(q *dns.Msg) []byte { b := pack(message(q, aRecord)); return b[:len(b)-2] },
		"trailing": func(q *dns.Msg) []byte { return append(pack(message(q, aRecord)), 0, 0, 0) },
		"count lie": func(q *dns.Msg) []byte {
			b := pack(message(q, aRecord))
			binary.BigEndian.PutUint16(b[6:], 2)
			return b
		},
	}
	for name, reply := range bad {
		s, g, _, h := resolving(t)
		s.set(func(q *dns.Msg, _ bool) [][]byte {
			return [][]byte{reply(q), pack(message(q, app+". 60 IN A 93.184.216.35"))}
		})
		got, err := query(g, h)
		if err != nil || len(got.Records) != 1 || got.Records[0].Value != "93.184.216.35" {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	s, g, _, h := resolving(t)
	s.set(func(q *dns.Msg, _ bool) [][]byte {
		return append(slices.Repeat([][]byte{bad["id"](q)}, maxDiscarded+1), pack(message(q, aRecord)))
	})
	if got, err := query(g, h); !errors.Is(err, ErrDNS) {
		t.Errorf("discard limit: %+v %v", got, err)
	}
}

func TestOnlyRecordsOnTheAliasChainCount(t *testing.T) { // N41, N26
	chain := func(n int) (out []string) {
		from := app + "."
		for i := range n {
			to := "c" + strconv.Itoa(i) + ".example.net."
			out, from = append(out, from+" 60 IN CNAME "+to), to
		}
		return append(out, from+" 60 IN A 93.184.216.34", "evil.example.net. 60 IN A 10.0.0.1")
	}
	for name, c := range map[string]struct {
		records []string
		ok      bool
	}{
		"direct":                   {chain(0), true},
		"8 aliases":                {chain(maxAliases), true},
		"9 aliases":                {chain(maxAliases + 1), false},
		"loop":                     {[]string{app + ". 1 IN CNAME b.example.net.", "b.example.net. 1 IN CNAME " + app + "."}, false},
		"two aliases for one name": {[]string{app + ". 1 IN CNAME b.example.net.", app + ". 1 IN CNAME c.example.net."}, false},
		"101 records":              {slices.Repeat([]string{aRecord}, maxRecords+1), false},
	} {
		s, g, _, h := resolving(t)
		s.set(func(q *dns.Msg, tcp bool) [][]byte {
			m := message(q, c.records...)
			m.Compress = true
			return [][]byte{pack(m)}
		})
		got, err := query(g, h)
		if c.ok && (err != nil || len(got.Records) != 1 || got.Records[0].Value != "93.184.216.34") {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if !c.ok && !errors.Is(err, ErrDNS) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestAliasWithoutAddressIsFollowedByAQuery(t *testing.T) {
	s, g, _, h := resolving(t)
	s.set(zone(map[string][]string{
		app + ". A":           {app + ". 1 IN CNAME edge.example.net."},
		"edge.example.net. A": {"edge.example.net. 1 IN A 93.184.216.34"},
	}))
	got, err := query(g, h)
	if err != nil || len(got.Records) != 1 || !slices.Equal(got.Aliases, []string{"edge.example.net"}) || s.queries.Load() != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	s.set(zone(map[string][]string{
		app + ". AAAA":        {app + ". 1 IN CNAME b.example.net."},
		"b.example.net. AAAA": {"b.example.net. 1 IN CNAME " + app + "."},
	}))
	if _, err := g.Query(context.Background(), h, app, "AAAA"); !errors.Is(err, ErrDNS) {
		t.Fatalf("loop across replies: %v", err)
	}
}

func TestQueriesAreAuditedBoundedAndInterruptible(t *testing.T) { // N43
	s, g, fs, h := resolving(t) // silent
	start := time.Now()
	if _, err := query(g, h); !errors.Is(err, ErrDNS) || s.queries.Load() != 2 {
		t.Fatalf("one retry: %v after %d queries", err, s.queries.Load())
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("took %v", d)
	}

	s, g, fs, h = resolving(t)
	s.set(zone(nil))
	fs.mu.Lock()
	fs.noSend = true // only the record that precedes the datagram fails
	fs.mu.Unlock()
	if _, err := query(g, h); !errors.Is(err, store.ErrWrite) || s.queries.Load() != 0 {
		t.Fatalf("failed audit: %v, %d queries sent", err, s.queries.Load())
	}

	s, g, _, h = resolving(t)
	g.maxQueries = 1
	s.set(zone(nil))
	_, err1 := query(g, h)
	_, err2 := g.Query(context.Background(), h, app, "AAAA")
	if err1 != nil || !errors.Is(err2, ErrQueryBudget) || s.queries.Load() != 1 {
		t.Fatalf("budget: %v %v %d", err1, err2, s.queries.Load())
	}

	s, g, _, h = resolving(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.set(func(*dns.Msg, bool) [][]byte { cancel(); return nil })
	start = time.Now()
	if _, err := g.Query(ctx, h, app, "A"); err == nil || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("cancel: %v after %v", err, time.Since(start))
	}
}

func TestAnUngrantedQuerySendsNothing(t *testing.T) {
	s, g, _, h := resolving(t)
	if _, err := g.Query(context.Background(), h, "other.example.com", "A"); !errors.Is(err, ErrRefused) || s.queries.Load() != 0 {
		t.Fatal(err, s.queries.Load())
	}
}

func TestSystemResolver(t *testing.T) { // N40, N42
	set := func(body string) {
		path := filepath.Join(t.TempDir(), "resolv.conf")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		old := resolvConf
		resolvConf = path
		t.Cleanup(func() { resolvConf = old })
	}
	set("# c\nsearch corp.example\nnameserver 127.0.0.53\nnameserver 10.0.0.1\n")
	g, _, _, _ := newGuardFor(t, baseConfig)
	if g.Resolver() != netip.MustParseAddrPort("127.0.0.53:53") {
		t.Fatal(g.Resolver())
	}
	for _, first := range []string{
		"169.254.169.254", "::ffff:169.254.169.254", "168.63.129.16", "fd00:c1::a9fe:a9fe",
		"fe80::1%eth0", "ns.example.com", "10.0.0.1:5353", "",
	} {
		set("nameserver " + first + "\nnameserver 10.0.0.1\n")
		run, _ := newRun(t, baseConfig)
		if _, err := Open(run, "unused"); !errors.Is(err, ErrResolver) {
			t.Errorf("%q: %v", first, err)
		}
	}
}
