//go:build linux

package netguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in time: %s", what)
		}
	}
}

// A scanner that was turned away did not see what it asked for.
func TestEveryRefusalLeavesTheCheckUnfinished(t *testing.T) {
	g, _, _ := activeGuard(t, "93.184.216.34", "443")
	verified(t, g, app)
	for request, code := range map[string]string{
		connectTo("198.51.100.10", 443):                       "403",
		connectTo("93.184.216.34", 80):                        "403",
		connectTo("evil.example", 443):                        "403",
		"CONNECT nowhere HTTP/1.1\r\nHost: x\r\n\r\n":         "400",
		"GET / HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n":       "405",
		"\x16\x03\x01 this is not a proxy request\r\n\r\n":    "400",
		"GET / HTTP/1.1\r\nX: " + strings.Repeat("a", 32<<10): "400",
	} {
		h := passiveIssue(t, g, "active.port-scan", app, opActiveEgress)
		e := startActive(t, g, h)
		if h.Unfinished() {
			t.Fatal("unfinished before anything was asked")
		}
		expect(t, e, request, code)
		if !h.Unfinished() || e.Rejected() != 1 || e.Served() != 0 {
			t.Errorf("%.40q: unfinished=%v rejected=%d served=%d", request, h.Unfinished(), e.Rejected(), e.Served())
		}
	}

	_, _, _, h, e, err := providerProxy(t, "[subfinder, shodan]", nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, e, connectTo("crt.sh", 443), "403")
	if !h.Unfinished() {
		t.Error("a refused provider host left the check finished")
	}
}

func TestRequestsThatNeverArriveAreCounted(t *testing.T) {
	for name, ask := range map[string]func(net.Conn){
		"closed":  func(c net.Conn) { _ = c.Close() },
		"partial": func(c net.Conn) { _, _ = io.WriteString(c, "CONNECT 93."); _ = c.Close() },
		"silent":  func(net.Conn) {}, // until the proxy's own limit
	} {
		t.Run(name, func(t *testing.T) {
			g, fs, _ := activeGuard(t, "93.184.216.34", "443")
			h := verified(t, g, app)
			e := startActive(t, g, h)
			c, err := net.Dial("unix", e.SocketPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			ask(c)
			for end := time.Now().Add(8 * time.Second); e.Rejected() == 0 && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond)
			}
			e.Close()
			if got := fs.with("reason"); !h.Unfinished() || e.Rejected() != 1 || len(got) != 1 || got[0]["reason"] != "request" {
				t.Errorf("unfinished=%v rejected=%d records=%v", h.Unfinished(), e.Rejected(), got)
			}
		})
	}
}

// Clients the proxy had no slot for are counted when it closes.
func TestClientsWaitingForASlotAreCounted(t *testing.T) {
	g, _, _ := activeGuard(t, "93.184.216.34", "443")
	h := verified(t, g, app)
	e := startActive(t, g, h)
	const extra = 5
	for range maxEgressClients + extra {
		c, err := net.Dial("unix", e.SocketPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	e.Close()
	if n := e.Rejected(); n != maxEgressClients+extra || !h.Unfinished() {
		t.Errorf("%d counted, want %d; unfinished=%v", n, maxEgressClients+extra, h.Unfinished())
	}
}

func TestAClosedProxyWithNothingPendingIsFinished(t *testing.T) {
	s := newEcho(t)
	_, _, h, e := activeOnLoopback(t, s)
	if _, _, line := ask(t, e, connectTo("127.0.0.1", s.port)); !strings.Contains(line, "200") {
		t.Fatalf("got %q", line)
	}
	eventually(t, "served", func() bool { return e.Served() == 1 })
	e.Close()
	if h.Unfinished() || e.Rejected() != 0 {
		t.Errorf("unfinished=%v rejected=%d", h.Unfinished(), e.Rejected())
	}
}

func TestAnAcceptFailureEndsTheProxy(t *testing.T) {
	g, _, _ := activeGuard(t, "93.184.216.34", "443")
	h := verified(t, g, app)
	e := startActive(t, g, h)
	_ = e.ln.Close()
	select {
	case <-e.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the proxy goes on without a listener")
	}
	e.Close()
	if !h.Unfinished() {
		t.Error("the check counts as finished")
	}
}

// A connection made for a client that has gone is neither kept nor a result.
func TestAConnectionForADepartedClientIsNotKept(t *testing.T) {
	t.Run("while queued", func(t *testing.T) {
		s := newEcho(t)
		g, _, h, e := activeOnLoopback(t, s)
		g.rates = rates{dns: 1e6, tcp: 1, tcpEach: 1e6, http: 1e6, httpEach: 1e6}
		if _, _, line := ask(t, e, connectTo("127.0.0.1", s.port)); !strings.Contains(line, "200") {
			t.Fatalf("got %q", line)
		}
		c, err := net.Dial("unix", e.SocketPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, connectTo("127.0.0.1", s.port))
		_ = c.Close()
		eventually(t, "the check is marked", h.Unfinished)
		time.Sleep(1200 * time.Millisecond) // its turn comes
		if n := s.accepted.Load(); n != 1 {
			t.Errorf("%d connections", n)
		}
	})
	t.Run("while connecting", func(t *testing.T) {
		s := newEcho(t)
		_, fs, h, e := activeOnLoopback(t, s)
		c, err := net.Dial("unix", e.SocketPath)
		if err != nil {
			t.Fatal(err)
		}
		fs.mu.Lock()
		fs.slow = func(d map[string]string) {
			if d["address"] != "" && d["outcome"] == "connected" {
				_ = c.Close()
				time.Sleep(50 * time.Millisecond)
			}
		}
		fs.mu.Unlock()
		_, _ = io.WriteString(c, connectTo("127.0.0.1", s.port))
		eventually(t, "the target connection is closed", func() bool { return s.closed.Load() == 1 })
		eventually(t, "the check is marked", h.Unfinished)
		if e.Served() != 0 {
			t.Error("counted as served")
		}
	})
}

// Refused and unanswered are results; a connection this host could not try is not.
func TestOnlyWhatTheTargetDidIsAResult(t *testing.T) {
	requireIsolatedFixture(t)
	for err, want := range map[error]bool{
		syscall.ECONNREFUSED:        true,
		syscall.ECONNRESET:          true,
		syscall.ETIMEDOUT:           true,
		os.ErrDeadlineExceeded:      true,
		syscall.ENETUNREACH:         false,
		syscall.EHOSTUNREACH:        false,
		syscall.EMFILE:              false,
		syscall.ENFILE:              false,
		syscall.EADDRNOTAVAIL:       false,
		syscall.EPERM:               false,
		errors.New("something new"): false,
	} {
		if got := answered(&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", err)}); got != want {
			t.Errorf("%v: %v", err, got)
		}
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := netip.MustParseAddrPort(closed.Addr().String()).Port()
	_ = closed.Close()
	for addr, unfinished := range map[string]bool{"127.0.0.1": false, "192.0.2.1": true} { // no route in the namespace
		g, _, _ := activeGuard(t, addr, itoa(int(port)))
		g.permit = func(a []netip.Addr) bool { return len(a) > 0 }
		h := verified(t, g, app)
		e := startActive(t, g, h)
		if _, _, line := ask(t, e, connectTo(addr, port)); !strings.Contains(line, " 50") {
			t.Errorf("%s: got %q", addr, line)
		}
		e.Close()
		if h.Unfinished() != unfinished || e.Served() != 0 {
			t.Errorf("%s: unfinished=%v served=%d", addr, h.Unfinished(), e.Served())
		}
	}

	_, g, _, h, e, err := providerProxy(t, "[subfinder, shodan]", map[string][]string{
		"api.shodan.io. A": {"api.shodan.io. 60 IN A 127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	g.permit = func(a []netip.Addr) bool { return len(a) > 0 }
	g.port = port
	if _, _, line := ask(t, e, connectTo("api.shodan.io", 443)); !strings.Contains(line, " 50") {
		t.Errorf("got %q", line)
	}
	if !h.Unfinished() {
		t.Error("an unreachable provider counts as a result")
	}
}

func TestATruncatedResponseLeavesTheCheckUnfinished(t *testing.T) {
	const head = "HTTP/1.1 200 OK\r\n"
	for name, c := range map[string]struct {
		response string
		whole    bool
	}{
		"length":            {head + "Content-Length: 5\r\n\r\nhello", true},
		"chunked":           {head + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", true},
		"until close":       {head + "Connection: close\r\n\r\nhello", true},
		"no content":        {"HTTP/1.1 204 No Content\r\n\r\n", true},
		"interim":           {"HTTP/1.1 100 Continue\r\n\r\n" + head + "Content-Length: 5\r\n\r\nhello", true},
		"nothing":           {"", false},
		"short head":        {head + "Content-Le", false},
		"short length":      {head + "Content-Length: 50\r\n\r\nhello", false},
		"short chunk":       {head + "Transfer-Encoding: chunked\r\n\r\n50\r\nhello", false},
		"interim only":      {"HTTP/1.1 100 Continue\r\n\r\n", false},
		"not HTTP":          {"SSH-2.0-OpenSSH_9.9\r\n", false},
		"over the limit":    {head + "\r\n" + strings.Repeat("a", maxForwardedResponse), false},
		"length over limit": {head + fmt.Sprintf("Content-Length: %d\r\n\r\n", maxForwardedResponse) + strings.Repeat("a", maxForwardedResponse), false},
	} {
		t.Run(name, func(t *testing.T) {
			response := c.response
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				for buf, one := "", make([]byte, 1); !strings.HasSuffix(buf, "\r\n\r\n"); buf += string(one) {
					if _, err := io.ReadFull(c, one); err != nil {
						return
					}
				}
				_, _ = io.WriteString(c, response)
			}()
			s := &echo{port: netip.MustParseAddrPort(l.Addr().String()).Port()}
			_, fs, h, e := activeOnLoopback(t, s)
			client, r, line := ask(t, e, "GET http://127.0.0.1:"+itoa(int(s.port))+"/ HTTP/1.1\r\nHost: x\r\n\r\n")
			rest, _ := io.ReadAll(r)
			_ = client.Close()
			e.Close()
			if c.whole && line+string(rest) != c.response {
				t.Errorf("relayed %q", line+string(rest))
			}
			outcome := ""
			for _, r := range fs.with("outcome") {
				if r["action"] == "http" {
					outcome = r["outcome"]
				}
			}
			if h.Unfinished() == c.whole || (e.Served() == 1) != c.whole || (outcome == "response") != c.whole {
				t.Errorf("unfinished=%v served=%d outcome=%q", h.Unfinished(), e.Served(), outcome)
			}
		})
	}
}

// The scanner's own departure ends a request that is still waiting for its answer.
func TestADepartedClientEndsItsRequest(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	asked, ended := make(chan struct{}), make(chan struct{})
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = c.Read(make([]byte, 1024))
		close(asked)
		_, _ = io.Copy(io.Discard, c) // and never answers
		close(ended)
	}()
	s := &echo{port: netip.MustParseAddrPort(l.Addr().String()).Port()}
	_, _, h, e := activeOnLoopback(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := net.Dial("unix", e.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "GET http://127.0.0.1:"+itoa(int(s.port))+"/ HTTP/1.1\r\nHost: x\r\n\r\n")
	for _, step := range []chan struct{}{asked, ended} {
		select {
		case <-step:
		case <-ctx.Done():
			t.Fatal("the target connection outlived its client")
		}
		_ = c.Close()
	}
	eventually(t, "the check is marked", h.Unfinished)
}
