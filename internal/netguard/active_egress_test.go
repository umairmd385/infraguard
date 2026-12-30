//go:build linux

package netguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/store"
)

const egressToken = "VERIFICATION_SECRET_TOKEN_123456"

// echo accepts TCP on loopback and returns what it is sent.
type echo struct {
	port     uint16
	accepted atomic.Int32
	closed   atomic.Int32
	arrived  chan time.Time
}

func newEcho(t *testing.T) *echo {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	e := &echo{port: netip.MustParseAddrPort(l.Addr().String()).Port(), arrived: make(chan time.Time, 100)}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			e.accepted.Add(1)
			e.arrived <- time.Now()
			go func() { defer e.closed.Add(1); defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return e
}

// count waits for the server to have accepted want connections, then returns how
// many it has: a dial completes before the other end's Accept returns.
func (e *echo) count(want int32) int32 {
	for end := time.Now().Add(3 * time.Second); e.accepted.Load() < want && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	return e.accepted.Load()
}

func sockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ig-e-*") // t.TempDir is too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// activeGuard opens an active run whose scope is app and whose grant covers the
// given ports of 93.184.216.0/24; app resolves to addr.
func activeGuard(t *testing.T, addr, ports string) (*Guard, *fakeStore, string) {
	t.Helper()
	d := newServer(t)
	d.set(zone(map[string][]string{
		"_infraguard." + app + ". TXT": {`_infraguard.` + app + `. 60 IN TXT "infraguard-verify=` + egressToken + `"`},
		app + ". A":                    {app + ". 60 IN A " + addr},
	}))
	path := activeConfigWithGrant(t, d.addr, app, "93.184.216.0/24", egressToken)
	grants := filepath.Join(filepath.Dir(path), "grants.yaml")
	body, err := os.ReadFile(grants)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grants, []byte(strings.Replace(string(body), "ports: [443]", "ports: ["+ports+"]", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	g, fs, _, _ := newGuardAt(t, path)
	return g, fs, path
}

func verified(t *testing.T, g *Guard, asset string) Handle {
	t.Helper()
	h := passiveIssue(t, g, "active.port-scan", asset, "control:verify", opActiveEgress)
	if _, err := g.VerifyControl(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	return h
}

// activeOnLoopback is a proxy whose verified target is the echo server.
func activeOnLoopback(t *testing.T, s *echo) (*Guard, *fakeStore, Handle, *Egress) {
	t.Helper()
	g, fs, _ := activeGuard(t, "127.0.0.1", itoa(int(s.port)))
	requireIsolatedFixture(t)
	g.permit = func(a []netip.Addr) bool { return len(a) > 0 }
	h := verified(t, g, app)
	return g, fs, h, startActive(t, g, h)
}

func startActive(t *testing.T, g *Guard, h Handle) *Egress {
	t.Helper()
	e, err := g.StartActiveEgress(t.Context(), h, sockDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

// ask sends one proxy request and returns the open connection and the status
// line, which is empty if the proxy closed the connection.
func ask(t *testing.T, e *Egress, request string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	c, err := net.Dial("unix", e.SocketPath)
	if err != nil {
		return nil, nil, ""
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, request)
	r := bufio.NewReader(c)
	line, _ := r.ReadString('\n')
	return c, r, line
}

func connectTo(host string, port uint16) string {
	return "CONNECT " + net.JoinHostPort(host, itoa(int(port))) + " HTTP/1.1\r\nHost: x\r\n\r\n"
}

func expect(t *testing.T, e *Egress, request, code string) {
	t.Helper()
	c, _, line := ask(t, e, request)
	if c != nil {
		_ = c.Close()
	}
	if !strings.Contains(line, " "+code+" ") {
		t.Errorf("%q: got %q, want %s", request, line, code)
	}
}

// ended reports whether the proxy closed an established tunnel.
func ended(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := io.Copy(io.Discard, c)
	return !errors.Is(err, os.ErrDeadlineExceeded)
}

func (f *fakeStore) with(key string) (out []map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.logged {
		if r[key] != "" {
			out = append(out, r)
		}
	}
	return out
}

func TestActiveEgressNeedsAVerifiedHandle(t *testing.T) { // S01
	g, _, _ := activeGuard(t, "93.184.216.34", "443")
	if _, err := g.StartActiveEgress(t.Context(), Handle{}, sockDir(t)); !errors.Is(err, ErrRefused) {
		t.Errorf("zero handle: %v", err)
	}
	unverified := passiveIssue(t, g, "active.port-scan", app, opActiveEgress)
	if _, err := g.StartActiveEgress(t.Context(), unverified, sockDir(t)); !errors.Is(err, ErrControlProof) || !unverified.Unfinished() {
		t.Errorf("no control proof: %v", err)
	}
	h := verified(t, g, app)
	other := passiveIssue(t, g, "active.port-scan", app, "control:verify")
	if _, err := g.StartActiveEgress(t.Context(), other, sockDir(t)); !errors.Is(err, ErrRefused) {
		t.Errorf("operation not granted: %v", err)
	}
	g.Release(h)
	if _, err := g.StartActiveEgress(t.Context(), h, sockDir(t)); !errors.Is(err, ErrRefused) {
		t.Errorf("released handle: %v", err)
	}
}

// S10: the grant covers a /24; the run's scope is less than that.
func TestActiveEgressAdmitsTheScopeNotTheGrant(t *testing.T) {
	g, fs, path := activeGuard(t, "93.184.216.34", "443")
	e := startActive(t, g, verified(t, g, app))
	for request, code := range map[string]string{
		connectTo("93.184.216.35", 443):                                 "403", // granted, not the scoped name's
		connectTo("93.184.216.34", 80):                                  "403",
		connectTo("198.51.100.10", 443):                                 "403",
		connectTo("127.0.0.1", 443):                                     "403",
		connectTo("::1", 443):                                           "403",
		connectTo("evil.example", 443):                                  "403",
		"GET http://93.184.216.34/ HTTP/1.1\r\nHost: x\r\n\r\n":         "403",
		"GET / HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n":                 "405",
		"GET http://u:p@93.184.216.34:443/ HTTP/1.1\r\nHost: x\r\n\r\n": "405",
	} {
		expect(t, e, request, code)
	}
	if e.Rejected() != 9 {
		t.Errorf("%d rejected", e.Rejected())
	}
	if len(fs.with("address")) != 0 {
		t.Errorf("a refused request was dialled: %v", fs.with("address"))
	}
	if got := fs.with("destination"); len(got) != 6 || got[0]["_type"] != "blocked" || got[0]["asset"] != app {
		t.Errorf("refusals on record: %v", got)
	}

	admits := func(g *Guard, asset, to string) bool {
		g.mu.Lock()
		pinned := g.pinned[asset]
		g.mu.Unlock()
		return g.activeDestination(asset, pinned, netip.MustParseAddrPort(to))
	}
	if !admits(g, app, "93.184.216.34:443") {
		t.Error("the pinned address is refused")
	}

	// A scoped range, with an exclusion that lies inside the grant.
	config, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ranged := filepath.Join(filepath.Dir(path), "ranged.yaml")
	if err := os.WriteFile(ranged, []byte(strings.Replace(string(config), "scope: {domains: ["+app+"]}",
		"scope: {cidrs: [93.184.216.0/27, 93.184.216.128/27], exclude_cidrs: [93.184.216.8/29]}", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	g2, _, _, _ := newGuardAt(t, ranged)
	for _, c := range []struct {
		asset, to string
		want      bool
	}{
		{"93.184.216.0/27", "93.184.216.1:443", true},
		{"93.184.216.0/27", "93.184.216.10:443", false},  // excluded
		{"93.184.216.0/27", "93.184.216.100:443", false}, // granted, not in scope
		{"93.184.216.0/27", "93.184.216.130:443", false}, // another check's target
		{"93.184.216.0/27", "93.184.216.1:80", false},
		{"93.184.216.128/27", "93.184.216.130:443", true},
	} {
		if got := admits(g2, c.asset, c.to); got != c.want {
			t.Errorf("%s from %s: %v", c.to, c.asset, got)
		}
	}
}

func TestActiveTargetKeepsItsFirstVerifiedAddresses(t *testing.T) { // ADR-0010
	g, _, _ := activeGuard(t, "93.184.216.34", "443")
	first := g.pin("x", []netip.Addr{netip.MustParseAddr("93.184.216.34")})
	if got := g.pin("x", []netip.Addr{netip.MustParseAddr("93.184.216.35")}); !slices.Equal(got, first) {
		t.Errorf("pinned addresses changed to %v", got)
	}
}

func TestActiveEgressRecordsEachConnectionBeforeItIsMade(t *testing.T) { // S15
	s := newEcho(t)
	_, fs, h, e := activeOnLoopback(t, s)
	early := make(chan bool, 1)
	fs.mu.Lock()
	fs.slow = func(d map[string]string) {
		if d["address"] != "" && d["outcome"] == "" {
			time.Sleep(50 * time.Millisecond)
			early <- s.accepted.Load() != 0
		}
	}
	fs.mu.Unlock()
	c, r, line := ask(t, e, connectTo("127.0.0.1", s.port)+"ping")
	if !strings.Contains(line, "200") {
		t.Fatalf("got %q", line)
	}
	_, _ = r.ReadString('\n')
	_ = c.(*net.UnixConn).CloseWrite()
	if body, _ := io.ReadAll(r); string(body) != "ping" {
		t.Errorf("relayed %q", body)
	}
	select {
	case connected := <-early:
		if connected {
			t.Error("connected before the intent was on record")
		}
	default:
		t.Error("the intent was not recorded")
	}
	got := fs.with("address")
	want := "127.0.0.1:" + itoa(int(s.port))
	if len(got) != 2 || got[0]["outcome"] != "" || got[1]["outcome"] != "connected" || got[0]["address"] != want ||
		got[0]["action_id"] != got[1]["action_id"] || got[0]["asset"] != app || got[0]["check"] != "active.port-scan" {
		t.Errorf("records %v", got)
	}
	if h.Unfinished() {
		t.Error("a relayed connection left the handle unfinished")
	}
}

func TestActiveEgressForwardsPlainHTTPAsARecordedRequest(t *testing.T) {
	s := newEcho(t)
	g, fs, h, e := activeOnLoopback(t, s)
	g.maxRequests = 1
	get := "GET http://127.0.0.1:" + itoa(int(s.port)) + "/x HTTP/1.1\r\nHost: elsewhere\r\nProxy-Authorization: secret\r\n\r\n"
	c, r, line := ask(t, e, get)
	if line != "GET /x HTTP/1.1\r\n" { // the echo of what was forwarded
		t.Fatalf("forwarded %q", line)
	}
	host, _ := r.ReadString('\n')
	if !strings.HasPrefix(host, "Host: 127.0.0.1:") {
		t.Errorf("forwarded %q", host)
	}
	_ = c.Close()
	expect(t, e, get, "429")
	if !h.Unfinished() {
		t.Error("a request over the limit left the handle finished")
	}
	e.Close()
	var http []string
	for _, r := range fs.with("action") {
		if r["action"] == "http" {
			http = append(http, r["outcome"])
		}
	}
	if len(http) != 2 || http[0] != "" || http[1] == "" {
		t.Errorf("http records %q", http)
	}
}

func TestActiveEgressKeepsTheRunsRatesAndLimit(t *testing.T) { // S07
	for name, r := range map[string]rates{
		"global":     {dns: 1e6, tcp: 10, tcpEach: 1e6, http: 1e6, httpEach: 1e6},
		"per target": {dns: 1e6, tcp: 1e6, tcpEach: 10, http: 1e6, httpEach: 1e6},
	} {
		t.Run(name, func(t *testing.T) {
			s := newEcho(t)
			g, _, h, e := activeOnLoopback(t, s)
			g.rates, g.maxConnections = r, 3
			second := startActive(t, g, passiveIssue(t, g, "active.port-scan", app, opActiveEgress))
			for i, p := range []*Egress{e, second, e} { // two proxies share the run's rates
				if _, _, line := ask(t, p, connectTo("127.0.0.1", s.port)); !strings.Contains(line, "200") {
					t.Fatalf("connection %d: %q", i, line)
				}
			}
			last := <-s.arrived
			for range 2 {
				at := <-s.arrived
				if gap := at.Sub(last); gap < 100*time.Millisecond-2*slack {
					t.Errorf("connections %v apart", gap)
				}
				last = at
			}
			if h.Unfinished() {
				t.Error("unfinished before the limit")
			}
			expect(t, e, connectTo("127.0.0.1", s.port), "429")
			if s.accepted.Load() != 3 || !h.Unfinished() {
				t.Errorf("accepted=%d unfinished=%v", s.accepted.Load(), h.Unfinished())
			}
		})
	}
}

func TestActiveEgressPermitsNothingAfterALedgerFailure(t *testing.T) { // S15
	for name, failOn := range map[string]func(map[string]string) bool{
		"intent":  func(d map[string]string) bool { return d["address"] != "" && d["outcome"] == "" },
		"outcome": func(d map[string]string) bool { return d["address"] != "" && d["outcome"] != "" },
		"refusal": func(d map[string]string) bool { return d["reason"] != "" },
	} {
		t.Run(name, func(t *testing.T) {
			s := newEcho(t)
			_, fs, h, e := activeOnLoopback(t, s)
			open, _, line := ask(t, e, connectTo("127.0.0.1", s.port))
			if !strings.Contains(line, "200") {
				t.Fatalf("got %q", line)
			}
			fs.mu.Lock()
			fs.failOn = func(_ string, d map[string]string) error {
				if failOn(d) {
					return store.ErrWrite
				}
				return nil
			}
			fs.mu.Unlock()
			want := int32(1)
			request := connectTo("127.0.0.1", s.port)
			switch name {
			case "outcome":
				want = 2 // made, and closed when its outcome could not be recorded
			case "refusal":
				request = connectTo("192.0.2.1", s.port)
			}
			if _, _, line := ask(t, e, request); strings.Contains(line, "200") {
				t.Errorf("permitted: %q", line)
			}
			if !ended(open) {
				t.Error("an open tunnel outlived the failure")
			}
			if _, _, line := ask(t, e, connectTo("127.0.0.1", s.port)); strings.Contains(line, "200") {
				t.Errorf("permitted afterwards: %q", line)
			}
			if got := s.count(want); got != want {
				t.Errorf("%d connections, want %d", got, want)
			}
			if e.Context().Err() == nil || (name != "refusal" && !h.Unfinished()) {
				t.Errorf("context=%v unfinished=%v", e.Context().Err(), h.Unfinished())
			}
		})
	}
}

func TestActiveEgressEndsWithItsAuthority(t *testing.T) {
	for name, end := range map[string]func(*Guard, Handle, context.CancelFunc){
		"run":    func(g *Guard, _ Handle, _ context.CancelFunc) { g.run.Cancel() },
		"handle": func(g *Guard, h Handle, _ context.CancelFunc) { g.Release(h) },
		"guard":  func(g *Guard, _ Handle, _ context.CancelFunc) { g.Close() },
		"caller": func(_ *Guard, _ Handle, cancel context.CancelFunc) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			s := newEcho(t)
			g, _, h, _ := activeOnLoopback(t, s)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			e, err := g.StartActiveEgress(ctx, h, sockDir(t))
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			open, _, line := ask(t, e, connectTo("127.0.0.1", s.port))
			if !strings.Contains(line, "200") {
				t.Fatalf("got %q", line)
			}
			end(g, h, cancel)
			if !ended(open) {
				t.Error("an open tunnel outlived the authority")
			}
			if _, _, line := ask(t, e, connectTo("127.0.0.1", s.port)); strings.Contains(line, "200") {
				t.Errorf("permitted afterwards: %q", line)
			}
			if got := s.count(1); got != 1 {
				t.Errorf("%d connections", got)
			}
		})
	}
}

func TestEgressRefusalsCannotFillTheLedger(t *testing.T) {
	g, fs, _ := activeGuard(t, "93.184.216.34", "443")
	e := startActive(t, g, verified(t, g, app))
	for range maxEgressRefusals + 7 {
		expect(t, e, connectTo("198.51.100.10", 443), "403")
	}
	e.Close()
	if n := len(fs.with("reason")); n != maxEgressRefusals {
		t.Errorf("%d refusals recorded one by one", n)
	}
	if got := fs.with("unlisted"); len(got) != 1 || got[0]["unlisted"] != "7" {
		t.Errorf("summary %v", got)
	}
}
