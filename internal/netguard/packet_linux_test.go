//go:build linux

package netguard

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"example.invalid/infraguard/internal/authz"
)

type packet struct {
	at       time.Time
	proto    byte
	dst      netip.Addr
	from, to uint16
	flags    byte
}

type capture struct {
	mu   sync.Mutex
	seen []packet
}

// take returns everything sent since the last call.
func (c *capture) take() []packet {
	time.Sleep(300 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.seen
	c.seen = nil
	return out
}

// startCapture records every packet leaving on lo, IP or not understood.
func startCapture(t *testing.T) *capture {
	t.Helper()
	const all = unix.ETH_P_ALL<<8&0xff00 | unix.ETH_P_ALL>>8 // network byte order
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, all)
	if err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo")
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: lo.Index})
	}
	if err != nil {
		t.Fatal(err)
	}
	c := &capture{}
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				return
			}
			ll, ok := from.(*unix.SockaddrLinklayer)
			if !ok || ll.Pkttype != unix.PACKET_OUTGOING {
				continue // lo shows each packet twice
			}
			p := packet{at: time.Now()}
			if n >= 24 && buf[0]>>4 == 4 {
				l := int(buf[0]&0xf) * 4
				p.proto, p.dst = buf[9], netip.AddrFrom4([4]byte(buf[16:20]))
				p.from, p.to = binary.BigEndian.Uint16(buf[l:]), binary.BigEndian.Uint16(buf[l+2:])
				if p.proto == unix.IPPROTO_TCP {
					p.flags = buf[l+13]
				}
			}
			c.mu.Lock()
			c.seen = append(c.seen, p)
			c.mu.Unlock()
		}
	}()
	return c
}

// intents counts the audit records written before something was sent.
func intents(t *testing.T, path string) (queries, connections int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		var r struct {
			Type string
			Data map[string]string
		}
		if err := json.Unmarshal(lines.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		switch {
		case r.Data["outcome"] != "":
		case r.Type == "query" && r.Data["transport"] != "":
			queries++
		case r.Type == "connection" && r.Data["address"] != "":
			connections++
		}
	}
	return queries, connections
}

// Run by scripts/qualification/packet-capture.sh, inside a network namespace
// where lo also carries the two addresses below. The destination policy, port
// and rates are the production ones; only the fixture's root certificate and a
// loopback resolver differ.
func TestQualifyPackets(t *testing.T) {
	if os.Getenv("INFRAGUARD_PACKET") != "1" {
		t.Skip("run scripts/qualification/packet-capture.sh")
	}
	const blocked = "blocked.example.com"
	allowed, private := netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.9.9.9")
	web := newTarget(t, 1, reply(ok), netip.AddrPortFrom(allowed, 443).String())
	trap := newTarget(t, 1, reply(ok), netip.AddrPortFrom(private, 443).String())
	d := newServer(t)
	d.set(zone(map[string][]string{
		app + ". A": {app + ". 60 IN A " + allowed.String()}, blocked + ". A": {blocked + ". 60 IN A " + private.String()},
	}))
	resolver := netip.MustParseAddrPort(d.addr).Port()
	config := strings.Replace(withResolver(d.addr), "other.example.com", blocked, 1)
	wire := startCapture(t)

	// sent sorts what left into queries and connection attempts; a reply from
	// a fixture is ignored, and anything else fails the test.
	sent := func(step string) (queries, syns []packet) {
		for _, p := range wire.take() {
			switch {
			case p.proto == unix.IPPROTO_UDP && p.to == resolver:
				queries = append(queries, p)
			case p.proto == unix.IPPROTO_TCP && p.to == 443:
				if p.dst != allowed {
					t.Errorf("%s: prohibited packet to %s:443", step, p.dst)
				}
				if p.flags&0x12 == 0x02 {
					syns = append(syns, p)
				}
			case p.from == resolver || p.from == 443:
			default:
				t.Errorf("%s: unexpected packet %+v", step, p)
			}
		}
		return queries, syns
	}
	nothing := func(step string) {
		if q, s := sent(step); len(q)+len(s) != 0 {
			t.Errorf("%s: %d queries, %d connections", step, len(q), len(s))
		}
	}

	open := func(cfg, root string) (*Guard, *authz.Run) {
		run, _ := newRun(t, cfg)
		g, err := Open(run, root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		g.roots = web.roots
		return g, run
	}
	issueFor := func(g *Guard, name string) (Handle, error) {
		return g.Issue("http.response", name, "dns:"+name+":A", "dns:"+name+":AAAA", "tcp:443", "tls", "http:GET")
	}

	// Empty scope: there is no run at all.
	path := filepath.Join(t.TempDir(), "empty.yaml")
	empty := strings.Replace(config, "[app.example.com, "+blocked+", mismatch.example.net]", "[]", 1)
	empty = strings.Replace(empty, "  dkim_selectors: {app.example.com: [s1]}\n", "", 1)
	if err := os.WriteFile(path, []byte(empty), 0o600); err != nil || empty == config {
		t.Fatal("setup", err)
	}
	if run, err := authz.Open(context.Background(), path, authz.SystemClock()); err == nil {
		if _, err := issueFor(mustGuard(t, run), app); err == nil {
			t.Error("a handle was issued from an empty scope")
		}
	}
	nothing("empty scope")

	g, run := open(config, "/reports/ended")
	h, err := issueFor(g, app)
	if err != nil {
		t.Fatal(err)
	}
	run.Cancel()
	if _, err := g.Get(context.Background(), h, allowed); err == nil {
		t.Error("ended run acted")
	}
	nothing("ended run")

	real := createStore
	createStore = func(parent context.Context, _, _ string) (ledger, error) {
		ctx, cancel := context.WithCancel(parent)
		return &fakeStore{ctx: ctx, cancel: cancel}, nil
	}
	g, _ = open(config, "unused")
	createStore = real
	h, err = issueFor(g, app)
	if err != nil {
		t.Fatal(err)
	}
	g.store.(*fakeStore).noSend = true
	if _, err := g.Get(context.Background(), h, allowed); err == nil {
		t.Error("acted with a failing audit")
	}
	nothing("failed audit")

	g, run = open(config, "/reports/blocked")
	h, err = issueFor(g, blocked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Get(context.Background(), h, private); !errors.Is(err, ErrBlocked) {
		t.Errorf("blocked destination: %v", err)
	}
	q, s := sent("blocked destination")
	aq, ac := intents(t, filepath.Join("/reports/blocked", run.RunID(), "audit.jsonl"))
	if len(q) != aq || len(q) == 0 || len(s) != 0 || ac != 0 || trap.accepted.Load() != 0 {
		t.Errorf("blocked destination: %d queries for %d records, %d connections", len(q), aq, len(s))
	}

	g, run = open(config, "/reports/permitted")
	for range 3 {
		h, err = issueFor(g, app)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.Get(context.Background(), h, allowed); err != nil {
			t.Fatal(err)
		}
	}
	q, s = sent("permitted")
	aq, ac = intents(t, filepath.Join("/reports/permitted", run.RunID(), "audit.jsonl"))
	if len(q) != 2 || aq != 2 || len(s) != 3 || ac != 3 || web.accepted.Load() != 3 {
		t.Fatalf("permitted: %d queries for %d records, %d connections for %d records", len(q), aq, len(s), ac)
	}
	// Defaults: 5 DNS/s; 1 connection/s to a name or address. Capture
	// timestamps are taken in user space, hence the tolerance.
	const tolerance = 20 * time.Millisecond
	dnsGap := q[1].at.Sub(q[0].at)
	t.Logf("DNS gap %v; connection gaps %v, %v", dnsGap, s[1].at.Sub(s[0].at), s[2].at.Sub(s[1].at))
	if dnsGap < 200*time.Millisecond-tolerance || s[1].at.Sub(s[0].at) < time.Second-tolerance || s[2].at.Sub(s[1].at) < time.Second-tolerance {
		t.Error("a rate was exceeded on the wire")
	}
}

func mustGuard(t *testing.T, run *authz.Run) *Guard {
	t.Helper()
	g, err := Open(run, "/reports/empty")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g
}
