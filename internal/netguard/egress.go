package netguard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxEgressClients  = 64 // scanner connections served at once by one proxy
	maxEgressRefusals = 30 // refusals recorded one by one; the rest are counted
	maxProxyRequest   = 16 << 10
	proxyRequestWait  = 5 * time.Second
	drainEgress       = 20 * time.Millisecond // for clients still in the listen queue at the end
)

// ErrEgress reports a proxy that could not be established.
var ErrEgress = errors.New("egress proxy could not be established")

var (
	// errUntried is an ErrConnect that says nothing about the target.
	errUntried  = fmt.Errorf("%w: it could not be tried", ErrConnect)
	errDeparted = errors.New("the client left before it was served")
)

// Egress is a proxy on a private Unix socket through which one sandboxed
// scanner reaches the network. It acts under one Handle: every connection is
// paced, counted, recorded before it is made and dialled as the guard's own are,
// and everything it has open ends with the handle, the run, the storage, or the
// first record that cannot be written.
type Egress struct {
	SocketPath string

	g        *Guard
	h        *handle
	op       string
	ln       *net.UnixListener
	ctx      context.Context
	end      context.CancelCauseFunc
	clients  chan struct{}
	wg       sync.WaitGroup
	closing  sync.Once
	rejected atomic.Int64
	refusals atomic.Int64
	served   atomic.Int64
}

// proxyClient is one connection from the scanner.
type proxyClient struct {
	net.Conn
	br  *bufio.Reader     // over lim
	lim *io.LimitedReader // over Conn
}

// serveEgress opens a proxy for h, which must grant op. handle serves one
// client connection.
func (g *Guard) serveEgress(ctx context.Context, h Handle, op, sockDir string, handle func(*Egress, *proxyClient)) (_ *Egress, failed error) {
	defer h.note(&failed)
	if !filepath.IsAbs(sockDir) {
		return nil, ErrEgress
	}
	if err := g.record("connection", map[string]string{"check": h.h.check, "asset": h.h.asset, "operation": op}); err != nil {
		return nil, err
	}
	if err := g.mayAct(ctx, h.h); err != nil {
		return nil, err
	}
	path := filepath.Join(sockDir, "egress.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"}) // refuses a path already in use
	if err != nil {
		return nil, errors.Join(ErrEgress, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, errors.Join(ErrEgress, err)
	}
	e := &Egress{SocketPath: path, g: g, h: h.h, op: op, ln: ln, clients: make(chan struct{}, maxEgressClients)}
	e.ctx, e.end = context.WithCancelCause(h.h.ctx)
	stopCaller := context.AfterFunc(ctx, func() { e.end(context.Cause(ctx)) })
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer stopCaller()
		e.serve(handle)
	}()
	return e, nil
}

// Context ends when the proxy can permit nothing more. The scanner must run
// under it: what it reports after that is not evidence.
func (e *Egress) Context() context.Context { return e.ctx }

// Rejected counts the requests that were refused, over a limit included.
func (e *Egress) Rejected() int64 { return e.rejected.Load() }

// Served counts the connections and plain requests that got what they asked for.
// Without one, a scanner's silence says nothing about its target.
func (e *Egress) Served() int64 { return e.served.Load() }

// Close stops the proxy, waits for every connection to end and records how many
// refusals were not recorded one by one. Whatever still waited leaves the handle
// unfinished, so a check may be judged only after this.
func (e *Egress) Close() {
	if e == nil {
		return
	}
	e.closing.Do(func() {
		e.end(context.Canceled)
		e.wg.Wait()
		if n := e.refusals.Load() - maxEgressRefusals; n > 0 {
			_ = e.g.record("blocked", map[string]string{"check": e.h.check, "asset": e.h.asset,
				"operation": e.op, "unlisted": strconv.FormatInt(n, 10)})
		}
	})
}

func (e *Egress) serve(handle func(*Egress, *proxyClient)) {
	defer func() { _ = e.ln.Close() }()
	woken := make(chan struct{})
	context.AfterFunc(e.ctx, func() {
		_ = e.ln.SetDeadline(time.Now()) // interrupts Accept and keeps the queue
		close(woken)
	})
	for {
		select {
		case e.clients <- struct{}{}:
		case <-e.ctx.Done():
			<-woken
			e.drain()
			return
		}
		c, err := e.ln.Accept()
		if err != nil {
			if e.ctx.Err() == nil { // the scanner would go on without a proxy
				Handle{e.h}.note(&err)
				e.end(err)
			}
			<-woken
			e.drain()
			return
		}
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			defer func() { <-e.clients }()
			defer func() { _ = c.Close() }()
			defer context.AfterFunc(e.ctx, func() { _ = c.Close() })()
			lim := &io.LimitedReader{R: c, N: maxProxyRequest}
			handle(e, &proxyClient{Conn: c, br: bufio.NewReader(lim), lim: lim})
		}()
	}
}

// drain refuses the clients that were connected and never accepted: to the
// scanner they looked like connections.
func (e *Egress) drain() {
	_ = e.ln.SetDeadline(time.Now().Add(drainEgress))
	for {
		c, err := e.ln.Accept()
		if err != nil {
			return
		}
		_ = c.SetDeadline(time.Now().Add(drainEgress))
		e.refuse(c, "503 Service Unavailable", "not-served", netip.AddrPort{})
		_ = c.Close()
	}
}

// request reads the one proxy request a client connection may make, and refuses
// what is not one or does not arrive.
func (e *Egress) request(client *proxyClient) (*http.Request, bool) {
	_ = client.SetReadDeadline(time.Now().Add(proxyRequestWait))
	req, err := http.ReadRequest(client.br)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		e.refuse(client, "400 Bad Request", "request", netip.AddrPort{})
		return nil, false
	}
	return req, true
}

// attend watches a client that is waiting. The context returned ends with the
// proxy or when the client leaves, which includes closing only its sending side.
// settle ends the watch, after which client may be read again, and reports
// whether the client had left.
func (e *Egress) attend(client *proxyClient) (ctx context.Context, settle func() bool) {
	ctx, cancel := context.WithCancelCause(e.ctx)
	client.lim.N = maxProxyRequest // more than br holds, so the limit is not taken for an end
	left, done := false, make(chan struct{})
	go func() {
		defer close(done)
		for {
			// What the client sends early stays in br, for the tunnel.
			_, err := client.br.Peek(client.br.Buffered() + 1)
			switch {
			case err == nil:
				continue
			case errors.Is(err, bufio.ErrBufferFull), errors.Is(err, os.ErrDeadlineExceeded):
			default:
				left = true
				cancel(errDeparted)
			}
			return
		}
	}()
	return ctx, sync.OnceValue(func() bool {
		_ = client.SetReadDeadline(time.Now())
		<-done
		_ = client.SetReadDeadline(time.Time{})
		cancel(nil)
		return left
	})
}

func status(client net.Conn, line string) {
	_, _ = io.WriteString(client, "HTTP/1.1 "+line+"\r\nConnection: close\r\n\r\n")
}

// refuse answers and records a request that is not permitted. reason is a code;
// what the scanner wrote is not recorded, only an address that parsed. The
// scanner did not see what it asked for, so the handle is left unfinished.
func (e *Egress) refuse(client net.Conn, line, reason string, to netip.AddrPort) {
	e.rejected.Add(1)
	failed := ErrRefused
	Handle{e.h}.note(&failed)
	if e.refusals.Add(1) <= maxEgressRefusals {
		data := map[string]string{"check": e.h.check, "asset": e.h.asset, "operation": e.op, "reason": reason}
		if to.IsValid() {
			data["destination"] = to.String()
		}
		if e.g.record("blocked", data) != nil {
			line = "503 Service Unavailable"
		}
	}
	status(client, line)
}

// failure answers a request that was permitted and did not get a connection.
// Except for a destination that refused or did not answer, which is a scanner's
// ordinary result, it leaves the handle unfinished, as a refusal does.
func (e *Egress) failure(client net.Conn, err error) {
	switch {
	case errors.Is(err, ErrConnect) && !errors.Is(err, errUntried) && e.ctx.Err() == nil:
		status(client, "502 Bad Gateway")
		return
	case errors.Is(err, ErrBlocked):
		e.refuse(client, "403 Forbidden", "destination", netip.AddrPort{})
	case errors.Is(err, ErrTargetBudget):
		e.rejected.Add(1)
		status(client, "429 Connection Limit Exceeded")
	default:
		e.rejected.Add(1)
		status(client, "503 Service Unavailable")
	}
	Handle{e.h}.note(&err)
}

// spent is asked before any pacing, so that a scanner that ignores the limit on
// connections cannot use up the run's rate.
func (e *Egress) spent(budgetKey string) bool {
	e.g.mu.Lock()
	defer e.g.mu.Unlock()
	return e.g.connections[budgetKey] >= e.g.maxConnections
}

// dial makes one recorded, paced connection. ctx is e.ctx or derives from it.
func (e *Egress) dial(ctx context.Context, to netip.AddrPort, budgetKey string) (net.Conn, string, error) {
	if e.spent(budgetKey) {
		return nil, "", ErrTargetBudget
	}
	conn, id, err := e.g.dialFor(ctx, e.h, to, budgetKey, e.g.maxConnections)
	if err != nil {
		return nil, "", err
	}
	// The outcome is on record; the run may have ended while it was written.
	if err := e.g.mayAct(ctx, e.h); err != nil {
		_ = conn.Close()
		return nil, "", err
	}
	return conn, id, nil
}

// tunnel tells the client it is connected and relays until both sides finish.
func (e *Egress) tunnel(client *proxyClient, remote net.Conn) {
	defer func() { _ = remote.Close() }()
	defer context.AfterFunc(e.ctx, func() { _ = remote.Close() })()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		e.failure(client, errDeparted)
		return
	}
	e.served.Add(1)
	relay := func(to net.Conn, from io.Reader) {
		_, _ = io.Copy(to, from)
		if cw, ok := to.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	var up sync.WaitGroup
	up.Add(1)
	go func() {
		defer up.Done()
		relay(remote, io.MultiReader(io.LimitReader(client.br, int64(client.br.Buffered())), client.Conn))
	}()
	relay(client, remote)
	up.Wait()
}
