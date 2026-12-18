package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
)

// P3-R1 M01: a response that was never fully received is not a malformed one.
func TestResponseEndingsAreDistinguished(t *testing.T) {
	requireIsolatedFixture(t)
	for name, c := range map[string]struct {
		serve   func(net.Conn)
		outcome string
	}{
		"closed unanswered": {reply(""), "incomplete"},
		"closed mid-header": {reply("HTTP/1.1 200 OK\r\nServer: x"), "incomplete"},
		"closed mid-line":   {reply("HTT"), "incomplete"},
		"reset": {func(c net.Conn) {
			raw := c.(*tls.Conn).NetConn().(*net.TCPConn)
			_ = raw.SetLinger(0)
			_ = raw.Close()
		}, "incomplete"},
		"malformed":    {reply("nonsense\r\n\r\n"), "invalid"},
		"not HTTP/1":   {reply("HTTP/2.0 200 OK\r\n\r\n"), "invalid"},
		"head too big": {reply("HTTP/1.1 200 OK\r\nX: " + strings.Repeat("a", maxHeader) + "\r\n\r\n"), "invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTarget(t, 1, c.serve)
			g, fs, h := reaching(t, s)
			got, err := get(g, h)
			if !errors.Is(err, ErrHTTP) || got.Status != 0 || err.Error() != ErrHTTP.Error() {
				t.Fatalf("%+v %v", got, err)
			}
			steps, records := actions(fs)
			checkRecords(t, records)
			if !slices.Equal(steps[len(steps)-2:], []string{"http:intent", "http:" + c.outcome}) {
				t.Errorf("%v, want %s", steps, c.outcome)
			}
		})
	}
}

// broken is a synthetic connection: no socket, only the endings under test.
type broken struct {
	write      func(p []byte) (int, error)
	read       error
	reads, got int
}

func (b *broken) Write(p []byte) (int, error) {
	n, err := b.write(p)
	b.got += n
	return n, err
}

func (b *broken) Read([]byte) (int, error) { b.reads++; return 0, b.read }

func whole(p []byte) (int, error) { return len(p), nil }

func failing(n int, err error) func([]byte) (int, error) {
	return func([]byte) (int, error) { return n, err }
}

// P3-R1 M01 and M02: every way the request or the response head can fail in
// transport. None yields a response, and none claims the peer sent bad HTTP.
func TestExchangeTransportFailures(t *testing.T) {
	for name, c := range map[string]struct {
		write     func(cancel context.CancelFunc) func([]byte) (int, error)
		read      error
		deadline  bool // the operation's own deadline has passed
		outcome   string
		afterSend bool // sent() is called and the response is awaited
	}{
		"write fails":      {write: func(context.CancelFunc) func([]byte) (int, error) { return failing(0, syscall.EPIPE) }, outcome: "failed"},
		"write is partial": {write: func(context.CancelFunc) func([]byte) (int, error) { return failing(7, syscall.ECONNRESET) }, outcome: "failed"},
		"write times out":  {write: func(context.CancelFunc) func([]byte) (int, error) { return failing(0, os.ErrDeadlineExceeded) }, outcome: "timeout"},
		"write cancelled": {write: func(cancel context.CancelFunc) func([]byte) (int, error) {
			return func([]byte) (int, error) { cancel(); return 0, net.ErrClosed }
		}, outcome: "cancelled"},
		"write after the deadline": {write: func(context.CancelFunc) func([]byte) (int, error) { return failing(0, net.ErrClosed) }, deadline: true, outcome: "timeout"},
		"read reset":               {read: syscall.ECONNRESET, outcome: "incomplete", afterSend: true},
		"read deadline":            {read: os.ErrDeadlineExceeded, outcome: "timeout", afterSend: true},
	} {
		for _, recorded := range []bool{true, false} {
			t.Run(name+map[bool]string{true: "", false: ", outcome unrecordable"}[recorded], func(t *testing.T) {
				g, fs, _, _ := newGuard(t)
				h := issue(t, g, "http.response", webOps...)
				request, err := g.begin(h.h, "http", map[string]string{"connection": "a0"})
				if err != nil {
					t.Fatal(err)
				}
				if !recorded {
					fs.failOn = func(string, map[string]string) error { return audit.ErrRecord }
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if c.deadline {
					ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
					defer cancel()
				}
				conn := &broken{write: whole, read: c.read}
				if c.write != nil {
					conn.write = c.write(cancel)
				}
				sent := 0
				got, err := exchange(ctx, conn, request, app, func() { sent++ })
				if !errors.Is(err, ErrHTTP) || got.Status != 0 || got.Header != nil {
					t.Fatalf("%+v %v", got, err)
				}
				if (sent == 1) != c.afterSend || (conn.reads > 0) != c.afterSend {
					t.Errorf("sent %d times, %d reads", sent, conn.reads)
				}
				steps, _ := actions(fs)
				if recorded {
					if !slices.Equal(steps, []string{"http:intent", "http:" + c.outcome}) {
						t.Errorf("%v, want %s", steps, c.outcome)
					}
					return
				}
				if !errors.Is(err, audit.ErrRecord) || !slices.Equal(steps, []string{"http:intent"}) {
					t.Errorf("%v %v", err, steps)
				}
				fs.mu.Lock()
				fs.failOn = nil // the storage works again; the guard must stay stopped
				fs.mu.Unlock()
				if _, err := g.Issue("http.response", app, webOps...); !errors.Is(err, audit.ErrRecord) {
					t.Errorf("a later handle: %v", err)
				}
				if _, err := g.Get(context.Background(), h, loopback); !errors.Is(err, audit.ErrRecord) {
					t.Errorf("a later request: %v", err)
				}
			})
		}
	}
}

// The same through the real TLS connection, on a socket that cannot be written.
func TestRequestWriteFailureOnASocket(t *testing.T) {
	s := newTarget(t, 1, reply(ok))
	g, fs, h := reaching(t, s)
	conn, closeConn, tcp, err := g.connect(context.Background(), h.h, loopback, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeConn()
	// the socket can no longer be written: the kernel refuses the request
	if err := conn.NetConn().(*boundedConn).Conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	request, err := g.begin(h.h, "http", map[string]string{"connection": tcp})
	if err != nil {
		t.Fatal(err)
	}
	got, err := exchange(context.Background(), conn, request, app, func() { t.Error("reported as sent") })
	if !errors.Is(err, ErrHTTP) || got.Status != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	if steps, _ := actions(fs); steps[len(steps)-1] != "http:failed" {
		t.Errorf("%v", steps)
	}
	time.Sleep(200 * time.Millisecond)
	if sent := s.requests(); strings.Contains(sent, "GET ") {
		t.Errorf("sent %q", sent)
	}
}
