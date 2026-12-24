package netguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/store"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// target is a TLS listener on loopback with a certificate for *.example.com.
type target struct {
	port     uint16
	roots    *x509.CertPool
	accepted atomic.Int32
	mu       sync.Mutex
	got      []string    // request bytes, one entry per connection
	arrived  []time.Time // when each connection was accepted
}

func (s *target) requests() string { s.mu.Lock(); defer s.mu.Unlock(); return strings.Join(s.got, "|") }

// newTarget answers each connection with serve, after reading the request head.
func newTarget(t *testing.T, chain int, serve func(net.Conn), listen ...string) *target {
	t.Helper()
	h := httptest.NewTLSServer(nil)
	h.Close()
	cert := h.TLS.Certificates[0]
	for len(cert.Certificate) < chain {
		cert.Certificate = append(cert.Certificate, cert.Certificate[0])
	}
	at := "127.0.0.1:0"
	if len(listen) > 0 {
		at = listen[0]
	}
	l, err := net.Listen("tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &target{port: netip.MustParseAddrPort(l.Addr().String()).Port(), roots: x509.NewCertPool()}
	s.roots.AddCert(h.Certificate())
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.arrived = append(s.arrived, time.Now())
			s.mu.Unlock()
			s.accepted.Add(1)
			go func() {
				c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
				defer c.Close()
				var head strings.Builder
				r := bufio.NewReader(c)
				for !strings.HasSuffix(head.String(), "\r\n\r\n") {
					line, err := r.ReadString('\n')
					head.WriteString(line)
					if err != nil {
						break
					}
				}
				s.mu.Lock()
				s.got = append(s.got, head.String())
				s.mu.Unlock()
				if head.Len() > 0 {
					serve(c)
				}
			}()
		}
	}()
	return s
}

func reply(text string) func(net.Conn) {
	return func(c net.Conn) { _, _ = io.WriteString(c, text) }
}

const ok = "HTTP/1.1 200 OK\r\nServer: fixture\r\nContent-Length: 0\r\n\r\n"

var webOps = []string{askA, askAAAA, "tcp:443", "tls", "http:GET"}

// reaching builds a guard whose test policy permits loopback and the fixture's
// port and certificate. Production has no way to set any of the three.
func reaching(t *testing.T, s *target) (*Guard, *fakeStore, Handle) {
	t.Helper()
	d := newServer(t)
	d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
	g, fs, _, _ := newGuardFor(t, withResolver(d.addr))
	requireIsolatedFixture(t)
	g.permit = func([]netip.Addr) bool { return true }
	g.port, g.roots = s.port, s.roots
	return g, fs, issue(t, g, "http.response", webOps...)
}

func get(g *Guard, h Handle) (Response, error) { return g.Get(context.Background(), h, loopback) }

func TestGetSendsOneRequestAndNeverReadsTheBody(t *testing.T) {
	// A body is promised and never finished: reading it would hang.
	s := newTarget(t, 1, func(c net.Conn) {
		_, _ = io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 301 Moved\r\nLocation: https://elsewhere.example/\r\nContent-Length: 1000\r\n\r\nsecret")
		_, _ = c.Read(make([]byte, 1))
	})
	g, _, h := reaching(t, s)
	for range 2 {
		start := time.Now()
		got, err := get(g, h)
		if err != nil || got.Status != 301 || got.Header["Location"][0] != "https://elsewhere.example/" || time.Since(start) > 2*time.Second {
			t.Fatalf("%+v %v after %v", got, err, time.Since(start))
		}
	}
	want := "GET / HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: infraguard\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if s.accepted.Load() != 2 || s.requests() != want+"|"+want {
		t.Errorf("connections=%d requests=%q", s.accepted.Load(), s.requests())
	}
}

func TestProxyVariablesAreIgnored(t *testing.T) {
	proxy := newTarget(t, 1, reply(ok))
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "https_proxy"} {
		t.Setenv(name, "http://127.0.0.1:"+strconv.Itoa(int(proxy.port)))
	}
	s := newTarget(t, 1, reply(ok))
	g, _, h := reaching(t, s)
	if _, err := get(g, h); err != nil || s.accepted.Load() != 1 || proxy.accepted.Load() != 0 {
		t.Fatal(err, s.accepted.Load(), proxy.accepted.Load())
	}
}

func TestUnverifiedConnectionCarriesNoApplicationData(t *testing.T) {
	requireIsolatedFixture(t)
	for name, change := range map[string]func(*Guard){
		"unknown authority": func(g *Guard) { g.roots = x509.NewCertPool() },
		"system roots":      func(g *Guard) { g.roots = nil },
	} {
		s := newTarget(t, 1, reply(ok))
		g, _, h := reaching(t, s)
		change(g)
		seen, err := g.Handshake(context.Background(), h, loopback)
		if err != nil || seen.Verified || seen.ChainTrusted || seen.Problem == "" || len(seen.Chain) != 1 || seen.Version == "" {
			t.Errorf("%s handshake: %+v %v", name, seen, err)
		}
		if _, err := get(g, h); !errors.Is(err, ErrUntrusted) {
			t.Errorf("%s get: %v", name, err)
		}
		time.Sleep(100 * time.Millisecond)
		if got := strings.ReplaceAll(s.requests(), "|", ""); got != "" {
			t.Errorf("%s: sent %q", name, got)
		}
	}
	s := newTarget(t, 1, reply(ok))
	g, _, h := reaching(t, s)
	if seen, err := g.Handshake(context.Background(), h, loopback); err != nil || !seen.Verified || seen.Problem != "" {
		t.Errorf("trusted: %+v %v", seen, err)
	}
}

func TestCertificateForAnotherNameIsNotVerified(t *testing.T) {
	requireIsolatedFixture(t)
	const other = "mismatch.example.net"
	s := newTarget(t, 1, reply(ok))
	g, _, _ := reaching(t, s)
	d := newServer(t)
	d.set(zone(map[string][]string{other + ". A": {other + ". 60 IN A 127.0.0.1"}}))
	g.resolver = netip.MustParseAddrPort(d.addr)
	h, err := g.Issue("http.response", other, "dns:"+other+":A", "dns:"+other+":AAAA", "tcp:443", "tls", "http:GET")
	if err != nil {
		t.Fatal(err)
	}
	if seen, err := g.Handshake(context.Background(), h, loopback); err != nil || seen.Verified || !seen.ChainTrusted {
		t.Errorf("%+v %v", seen, err)
	}
	if _, err := get(g, h); !errors.Is(err, ErrUntrusted) {
		t.Error(err)
	}
}

func TestNothingIsDialledWithoutPermission(t *testing.T) {
	requireIsolatedFixture(t)
	for name, c := range map[string]struct {
		arrange func(*Guard, *fakeStore, *Handle)
		addr    netip.Addr
		want    error
	}{
		"production policy":  {func(g *Guard, _ *fakeStore, _ *Handle) { g.permit = g.run.ScopePermitsAll }, loopback, ErrBlocked},
		"unresolved address": {func(*Guard, *fakeStore, *Handle) {}, netip.MustParseAddr("127.0.0.2"), ErrRefused},
		"refused at dial time": {func(g *Guard, _ *fakeStore, _ *Handle) {
			var calls atomic.Int32
			g.permit = func([]netip.Addr) bool { return calls.Add(1) == 1 }
		}, loopback, ErrBlocked},
		"no http operation": {func(g *Guard, _ *fakeStore, h *Handle) {
			*h, _ = g.Issue("http.response", app, askA, askAAAA, "tcp:443", "tls")
		}, loopback, ErrRefused},
		"no tcp operation": {func(g *Guard, _ *fakeStore, h *Handle) {
			*h, _ = g.Issue("http.response", app, askA, askAAAA, "tls", "http:GET")
		}, loopback, ErrRefused},
		"audit failure":  {func(_ *Guard, f *fakeStore, _ *Handle) { f.noDial = true }, loopback, store.ErrWrite},
		"target budget":  {func(g *Guard, _ *fakeStore, _ *Handle) { g.maxConnections = 0 }, loopback, ErrTargetBudget},
		"request budget": {func(g *Guard, _ *fakeStore, _ *Handle) { g.maxRequests = 0 }, loopback, ErrTargetBudget},
	} {
		s := newTarget(t, 1, reply(ok))
		g, fs, h := reaching(t, s)
		c.arrange(g, fs, &h)
		if _, err := g.Get(context.Background(), h, c.addr); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		time.Sleep(20 * time.Millisecond)
		if n := s.accepted.Load(); n != 0 {
			t.Errorf("%s: %d connections", name, n)
		}
	}
}

func TestRemoteInputIsBounded(t *testing.T) {
	big := "HTTP/1.1 200 OK\r\nX: " + strings.Repeat("a", maxHeader) + "\r\n\r\n"
	for name, c := range map[string]struct {
		chain int
		serve string
		want  error
	}{
		"headers":      {1, big, ErrHTTP},
		"endless 1xx":  {1, strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", 4000), ErrHTTP},
		"not http":     {1, "SSH-2.0-x\r\n\r\n", ErrHTTP},
		"certificates": {maxChain + 1, ok, ErrTLS},
	} {
		s := newTarget(t, c.chain, reply(c.serve))
		g, _, h := reaching(t, s)
		if _, err := get(g, h); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a, b := net.Pipe()
	defer a.Close()
	go func() { _, _ = b.Write(make([]byte, maxHandshake+1)); _ = b.Close() }()
	limited := &boundedConn{Conn: a, left: maxHandshake}
	if n, err := io.Copy(io.Discard, limited); n != maxHandshake || err == nil {
		t.Errorf("handshake bytes: %d %v", n, err)
	}
}

func TestCancellationInterruptsHandshakeAndRead(t *testing.T) { // N37
	requireIsolatedFixture(t)
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	hang := newTarget(t, 1, func(c net.Conn) { _, _ = c.Read(make([]byte, 1)) })
	for name, port := range map[string]uint16{
		"handshake": netip.MustParseAddrPort(silent.Addr().String()).Port(), "header read": hang.port,
	} {
		g, _, h := reaching(t, hang)
		g.port = port
		before := runtime.NumGoroutine()
		time.AfterFunc(200*time.Millisecond, g.run.Cancel)
		start := time.Now()
		if _, err := get(g, h); err == nil || time.Since(start) > 1200*time.Millisecond {
			t.Errorf("%s: %v after %v", name, err, time.Since(start))
		}
		for i := 0; runtime.NumGoroutine() > before && i < 100; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if n := runtime.NumGoroutine(); n > before {
			t.Errorf("%s: %d goroutines left", name, n-before)
		}
	}
}

func TestOpenRefusesEnvironmentThatChangesTLS(t *testing.T) {
	t.Run("GODEBUG", func(t *testing.T) {
		run, _ := newRun(t, withResolver(unusedResolver))
		t.Setenv("GODEBUG", "")
		if _, err := Open(run, "unused"); !errors.Is(err, ErrEnvironment) {
			t.Error(err)
		}
	})
	for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		t.Run(name+"-ignored", func(t *testing.T) {
			run, _ := newRun(t, withResolver(unusedResolver))
			t.Setenv(name, "/nonexistent/ca.pem")
			g, err := Open(run, "unused")
			if g != nil {
				g.Close()
			}
			if errors.Is(err, ErrEnvironment) {
				t.Errorf("%s should be ignored, got ErrEnvironment: %v", name, err)
			}
		})
	}
}
