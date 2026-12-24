package netguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// RESOURCE-LIMITS.
const (
	maxConnections = 30        // TCP connections per target per run
	maxRequests    = 10        // HTTP requests per target per run
	maxHandshake   = 256 << 10 // bytes read during a TLS handshake
	maxChain       = 10
	maxHeader      = 64 << 10 // response header bytes, interim responses included
)

// Connection errors. None carries remote text.
var (
	ErrConnect      = errors.New("connection failed")
	ErrTLS          = errors.New("TLS handshake failed")
	ErrUntrusted    = errors.New("certificate is not trusted for this name; nothing was sent")
	ErrHTTP         = errors.New("no usable HTTP response")
	ErrTargetBudget = errors.New("connection or request limit for this target is spent")
	ErrEnvironment  = errors.New("GODEBUG must not be set")
)

// TLSInfo is what a handshake showed. An unverified certificate is reported,
// and no application data goes over such a connection.
type TLSInfo struct {
	Version, CipherSuite string
	Chain                []*x509.Certificate
	Verified             bool
	Problem              string // why not verified
	// ChainTrusted reports that the chain leads to a trusted root once the
	// leaf's name and validity dates, judged separately, are set aside.
	ChainTrusted bool
}

// Response is the status line and headers of one GET /. The body is not read.
type Response struct {
	Status int
	Proto  string
	Header map[string][]string
}

// boundedConn limits what may be read until it is lifted.
type boundedConn struct {
	net.Conn
	left   int
	lifted bool
	wrote  bool // anything was offered to the socket
}

func (c *boundedConn) Write(p []byte) (int, error) {
	c.wrote = true
	return c.Conn.Write(p)
}

func (c *boundedConn) Read(p []byte) (int, error) {
	if c.lifted {
		return c.Conn.Read(p)
	}
	if c.left <= 0 {
		return 0, ErrTLS
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

// Handshake connects to one pinned address and reports the TLS session. It
// sends no application data.
func (g *Guard) Handshake(ctx context.Context, h Handle, addr netip.Addr) (TLSInfo, error) {
	if err := g.reachable(ctx, h, addr, "tcp:443", "tls"); err != nil {
		return TLSInfo{}, err
	}
	info, err := perform(ctx, g, h, "tls", func(ctx context.Context) (TLSInfo, error) {
		// Verification is done below so that a bad certificate can be described.
		var info TLSInfo
		_, done, _, err := g.connect(ctx, h.h, addr, func(state tls.ConnectionState) bool {
			info = TLSInfo{Version: tls.VersionName(state.Version), CipherSuite: tls.CipherSuiteName(state.CipherSuite),
				Chain: state.PeerCertificates}
			opts := x509.VerifyOptions{DNSName: h.h.asset, Roots: g.roots, Intermediates: x509.NewCertPool()}
			for _, c := range state.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			if _, err := state.PeerCertificates[0].Verify(opts); err != nil {
				info.Problem = clip(err.Error())
			} else {
				info.Verified = true
			}
			info.ChainTrusted = info.Verified || chainTrusted(state.PeerCertificates[0], opts)
			return info.Verified
		})
		if err != nil {
			return TLSInfo{}, err
		}
		done()
		return info, nil
	})
	if err == nil {
		outcome := "unverified"
		if info.Verified {
			outcome = "verified"
		}
		h.complete("tls:"+addr.String(), outcome)
	}
	return info, err
}

// chainTrusted verifies the chain without the name, at the nearest time the
// leaf is valid. Every issuer must also be current now, so that an expired
// intermediate is not put down to an expired leaf. It admits no connection.
func chainTrusted(leaf *x509.Certificate, opts x509.VerifyOptions) bool {
	now := time.Now()
	opts.DNSName, opts.CurrentTime = "", now
	if now.Before(leaf.NotBefore) {
		opts.CurrentTime = leaf.NotBefore
	} else if now.After(leaf.NotAfter) {
		opts.CurrentTime = leaf.NotAfter
	}
	chains, err := leaf.Verify(opts)
	return err == nil && slices.ContainsFunc(chains, func(chain []*x509.Certificate) bool {
		return !slices.ContainsFunc(chain[1:], func(c *x509.Certificate) bool {
			return now.Before(c.NotBefore) || now.After(c.NotAfter)
		})
	})
}

// Get makes one GET / over a verified connection of its own. No proxy, no
// reuse, no redirect.
func (g *Guard) Get(ctx context.Context, h Handle, addr netip.Addr) (Response, error) {
	if err := g.reachable(ctx, h, addr, "tcp:443", "tls", "http:GET"); err != nil {
		return Response{}, err
	}
	got, err := perform(ctx, g, h, "http:GET", func(ctx context.Context) (Response, error) {
		if !g.take(g.requests, h.h.asset, g.maxRequests) {
			return Response{}, ErrTargetBudget
		}
		conn, done, tcp, err := g.connect(ctx, h.h, addr, nil)
		if err != nil {
			return Response{}, err
		}
		defer done()
		// Paced here, just before the request leaves.
		sent, err := g.budget(ctx, limit{"http", g.rates.http},
			limit{"http name " + h.h.asset, g.rates.httpEach}, limit{"http address " + addr.String(), g.rates.httpEach})
		if err != nil {
			return Response{}, err
		}
		defer sent()
		request, err := g.begin(h.h, "http", map[string]string{"connection": tcp})
		if err != nil {
			return Response{}, err
		}
		if err := g.mayAct(ctx, h.h); err != nil {
			return Response{}, errors.Join(err, request.end("not-sent"))
		}
		return exchange(ctx, conn, request, h.h.asset, sent)
	})
	if err == nil {
		h.complete("http:"+addr.String(), strconv.Itoa(got.Status))
	}
	return got, err
}

// exchange sends the one request on a verified connection, reads the response
// head and records how that ended. sent is called once the request has left.
// The errors returned carry no transport or remote detail.
func exchange(ctx context.Context, conn io.ReadWriter, request action, host string, sent func()) (Response, error) {
	// The asset is a canonical hostname: it cannot break out of the header.
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+
		"\r\nUser-Agent: infraguard\r\nAccept: */*\r\nConnection: close\r\n\r\n"); err != nil {
		return Response{}, errors.Join(ErrHTTP, request.end(interrupted(ctx, err, "failed")))
	}
	sent()
	got, err := readHead(conn)
	if err != nil {
		outcome := "invalid"
		if errors.Is(err, errIncomplete) {
			outcome = "incomplete"
		}
		return Response{}, errors.Join(ErrHTTP, request.end(interrupted(ctx, err, outcome)))
	}
	if err := request.end("response", "status", strconv.Itoa(got.Status)); err != nil {
		return Response{}, err
	}
	return got, nil
}

// reachable checks, before anything is dialled, that the handle grants every
// operation involved and that addr is one pinned for its asset.
func (g *Guard) reachable(ctx context.Context, h Handle, addr netip.Addr, ops ...string) (failed error) {
	defer h.note(&failed)
	if err := g.healthy(); err != nil {
		return err
	}
	for _, op := range ops {
		if err := g.use(h, op); err != nil {
			return err
		}
	}
	pinned, err := g.Addresses(ctx, h)
	if err != nil {
		return err
	}
	if !slices.Contains(pinned, addr) {
		g.mu.Lock()
		h.h.fail()
		g.mu.Unlock()
		return g.refuse(h.h.check, h.h.asset, "address")
	}
	return nil
}

// budget waits for the rates and then, because time has passed, checks again
// that anything may still be done. ctx ends with the run and the guard.
func (g *Guard) budget(ctx context.Context, limits ...limit) (sent func(), err error) {
	sent, err = g.pace.wait(ctx, limits...)
	if err != nil {
		return nil, errors.Join(g.healthy(), err)
	}
	if err := g.healthy(); err != nil {
		sent()
		return nil, err
	}
	return sent, nil
}

// take counts one use against a per-target limit.
func (g *Guard) take(counts map[string]int, asset string, limit int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if counts[asset] >= limit {
		return false
	}
	counts[asset]++
	return true
}

// socket is the TCP connection to a pinned address, retried as configured. It
// is closed by done and when ctx ends.
func (g *Guard) socket(ctx context.Context, h *handle, addr netip.Addr) (raw net.Conn, done func(), tcp string, err error) {
	return g.socketFor(ctx, h, addr, h.asset, g.maxConnections)
}

func (g *Guard) socketFor(ctx context.Context, h *handle, addr netip.Addr, budgetKey string, maxConns int) (raw net.Conn, done func(), tcp string, err error) {
	to := netip.AddrPortFrom(addr, g.port)
	for attempt := 0; ; attempt++ {
		if raw, tcp, err = g.dialFor(ctx, h, to, budgetKey, maxConns); err == nil {
			break
		}
		if !errors.Is(err, ErrConnect) || attempt >= g.run.Settings().Assessment.Retries || ctx.Err() != nil {
			return nil, nil, "", err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	done = func() { stop(); _ = raw.Close() }
	return raw, done, tcp, nil
}

// connect dials the pinned address literal and completes a handshake for the
// asset's name: a TCP action, then a TLS action. With inspect nil the handshake
// verifies the certificate and the connection may carry data. With inspect set
// verification is left to it, for a connection on which nothing is ever written.
// done closes the socket; tcp identifies the connection in the ledger.
func (g *Guard) connect(ctx context.Context, h *handle, addr netip.Addr, inspect func(tls.ConnectionState) bool) (conn *tls.Conn, done func(), tcp string, err error) {
	return g.connectHost(ctx, h, addr, h.asset, h.asset, g.maxConnections, inspect)
}

func (g *Guard) connectHost(ctx context.Context, h *handle, addr netip.Addr, serverName, budgetKey string, maxConns int, inspect func(tls.ConnectionState) bool) (conn *tls.Conn, done func(), tcp string, err error) {
	raw, done, tcp, err := g.socketFor(ctx, h, addr, budgetKey, maxConns)
	if err != nil {
		return nil, nil, "", err
	}
	bounded := &boundedConn{Conn: raw, left: maxHandshake}
	long := false
	conn = tls.Client(bounded, &tls.Config{
		ServerName: serverName, RootCAs: g.roots, NextProtos: []string{"http/1.1"},
		InsecureSkipVerify:     inspect != nil, // only where nothing is ever written
		SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || len(s.PeerCertificates) > maxChain {
				long = true
				return ErrTLS
			}
			return nil
		},
	})
	handshake, err := g.begin(h, "tls", map[string]string{"connection": tcp})
	if err != nil {
		done()
		return nil, nil, "", err
	}
	if err := g.mayAct(ctx, h); err != nil {
		done()
		return nil, nil, "", errors.Join(err, handshake.end("not-sent"))
	}
	if herr := conn.HandshakeContext(ctx); herr != nil {
		done()
		outcome, result := "failed", ErrTLS
		var untrusted *tls.CertificateVerificationError
		if !long && errors.As(herr, &untrusted) {
			outcome, result = "untrusted", ErrUntrusted
		}
		if err := handshake.end(interrupted(ctx, herr, outcome)); err != nil {
			return nil, nil, "", err
		}
		return nil, nil, "", result
	}
	outcome := "verified"
	if inspect != nil && !inspect(conn.ConnectionState()) {
		outcome = "unverified"
	}
	if err := handshake.end(outcome); err != nil {
		done()
		return nil, nil, "", err
	}
	bounded.lifted = true
	return conn, done, tcp, nil
}

// dial is one TCP connection action, with the address and authorization checked
// again just before the system call.
func (g *Guard) dial(ctx context.Context, h *handle, to netip.AddrPort) (net.Conn, string, error) {
	return g.dialFor(ctx, h, to, h.asset, g.maxConnections)
}

func (g *Guard) dialFor(ctx context.Context, h *handle, to netip.AddrPort, budgetKey string, maxConns int) (net.Conn, string, error) {
	sent, err := g.budget(ctx, limit{"tcp", g.rates.tcp},
		limit{"tcp name " + budgetKey, g.rates.tcpEach}, limit{"tcp address " + to.Addr().String(), g.rates.tcpEach})
	if err != nil {
		return nil, "", err
	}
	defer sent()
	if !g.take(g.connections, budgetKey, maxConns) {
		return nil, "", ErrTargetBudget
	}
	connection, err := g.begin(h, "tcp", map[string]string{"address": to.String(), "transport": "tcp"})
	if err != nil {
		return nil, "", err
	}
	if err := g.mayAct(ctx, h); err != nil {
		return nil, "", errors.Join(err, connection.end("not-sent"))
	}
	var refused error
	dialer := net.Dialer{Timeout: g.run.Settings().Assessment.OperationTimeout, KeepAlive: -1, Control: func(_, address string, _ syscall.RawConn) error {
		got, err := netip.ParseAddrPort(address)
		switch {
		case err != nil || got != to || !g.permit([]netip.Addr{got.Addr()}):
			refused = ErrBlocked
		default:
			refused = g.mayAct(ctx, h)
		}
		sent() // the connect system call follows
		return refused
	}}
	conn, err := dialer.DialContext(ctx, "tcp", to.String())
	outcome, result := "connected", error(nil)
	switch {
	case refused != nil:
		outcome, result = "not-sent", refused
	case err != nil:
		outcome, result = interrupted(ctx, err, "failed"), ErrConnect
		if !answered(err) {
			result = errUntried
		}
	}
	if aerr := connection.end(outcome); aerr != nil {
		result = aerr
	}
	if result != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, "", result
	}
	return conn, connection.id, nil
}

// answered reports whether a failed dial says something about its target: it
// refused, or did not answer in time. Anything else (no route, no descriptor, no
// local port) may be this host's own condition.
func answered(err error) bool {
	var netErr net.Error
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.As(err, &netErr) && netErr.Timeout()
}

// errIncomplete marks a response head that did not arrive: the transport ended
// or failed first, so nothing is known about what the peer would have sent.
var errIncomplete = errors.New("response not received")

// readHead reads up to the end of the headers one byte at a time, so that no
// byte of the body is taken. A failure to read wraps errIncomplete and the
// transport's error; anything else is a head that was received and is wrong.
func readHead(conn io.Reader) (Response, error) {
	var head []byte
	total, one := 0, make([]byte, 1)
	for {
		for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			if total++; total > maxHeader {
				return Response{}, ErrHTTP
			}
			if _, err := io.ReadFull(conn, one); err != nil {
				return Response{}, errors.Join(ErrHTTP, errIncomplete, err)
			}
			head = append(head, one[0])
		}
		r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(head)), &http.Request{Method: http.MethodHead})
		if err != nil || r.ProtoMajor != 1 || r.StatusCode < 100 {
			return Response{}, ErrHTTP
		}
		_ = r.Body.Close() // empty: a HEAD reading of the headers alone
		if r.StatusCode >= 100 && r.StatusCode < 200 && r.StatusCode != http.StatusSwitchingProtocols {
			head = head[:0]
			continue
		}
		return Response{Status: r.StatusCode, Proto: r.Proto, Header: r.Header}, nil
	}
}
