package netguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/umairmd385/infraguard/internal/netaddr"
)

// ActivePolicy bounds an active-scanner egress proxy to granted CIDRs, ports,
// connection count, and connection/packet pacing (M4-S, ADR-0003).
type ActivePolicy struct {
	CIDRs          []netip.Prefix
	ExcludedCIDRs  []netip.Prefix
	Ports          []uint16
	Private        bool // false = enforce PublicDestination; true = enforce PrivateDestination(CIDRs)
	RatePerSecond  int  // max connections per second (default 2, max 100)
	MaxConnections int  // max total connections (default 30, max 1024)
}

var (
	// ErrActivePolicy reports invalid active egress policy configuration.
	ErrActivePolicy = errors.New("invalid active egress policy")
)

func normalizeActivePolicy(p ActivePolicy) (ActivePolicy, error) {
	if len(p.CIDRs) == 0 || len(p.Ports) == 0 || len(p.Ports) > 1024 {
		return ActivePolicy{}, ErrActivePolicy
	}
	for _, c := range p.CIDRs {
		if !c.IsValid() || c != c.Masked() || c.Addr().Is4In6() {
			return ActivePolicy{}, ErrActivePolicy
		}
		if p.Private && !netaddr.InPrivateRanges(c) {
			return ActivePolicy{}, ErrActivePolicy
		}
		if !p.Private && netaddr.SpecialUse(c) {
			return ActivePolicy{}, ErrActivePolicy
		}
	}
	for _, ex := range p.ExcludedCIDRs {
		if !ex.IsValid() || ex != ex.Masked() || ex.Addr().Is4In6() {
			return ActivePolicy{}, ErrActivePolicy
		}
	}
	for i, port := range p.Ports {
		if port == 0 || slices.Contains(p.Ports[:i], port) {
			return ActivePolicy{}, ErrActivePolicy
		}
	}
	if p.RatePerSecond <= 0 {
		p.RatePerSecond = 2
	}
	if p.RatePerSecond > 100 {
		p.RatePerSecond = 100
	}
	if p.MaxConnections <= 0 {
		p.MaxConnections = maxConnections
	}
	if p.MaxConnections > 1024 {
		p.MaxConnections = 1024
	}
	return p, nil
}

// ActiveEgress exposes a Unix-domain HTTP CONNECT proxy enforced by ActivePolicy
// for isolated M4-S active scanner namespaces.
type ActiveEgress struct {
	SocketPath string
	policy     ActivePolicy
	destCheck  func(netip.Addr) bool
	ln         net.Listener
	ctx        context.Context
	cancel     context.CancelFunc

	mu       sync.Mutex
	nextAt   time.Time
	used     int
	wg       sync.WaitGroup
	rejected atomic.Int64
}

// StartActiveEgress creates a private Unix domain listener inside sockDir
// accepting only HTTP CONNECT requests to granted IP literals and ports.
func StartActiveEgress(ctx context.Context, sockDir string, policy ActivePolicy) (*ActiveEgress, error) {
	norm, err := normalizeActivePolicy(policy)
	if err != nil {
		return nil, err
	}
	if sockDir == "" || !filepath.IsAbs(sockDir) {
		return nil, ErrActivePolicy
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sockPath := filepath.Join(sockDir, "egress.sock")
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}

	cctx, cancel := context.WithCancel(ctx)
	check := netaddr.PublicDestination
	if norm.Private {
		cit := slices.Clone(norm.CIDRs)
		check = func(a netip.Addr) bool { return netaddr.PrivateDestination(a, cit) }
	}
	ae := &ActiveEgress{
		SocketPath: sockPath,
		policy:     norm,
		destCheck:  check,
		ln:         ln,
		ctx:        cctx,
		cancel:     cancel,
	}
	stopWatch := context.AfterFunc(cctx, func() { _ = ln.Close() })
	ae.wg.Add(1)
	go func() {
		defer ae.wg.Done()
		defer stopWatch()
		ae.serve()
	}()
	return ae, nil
}

// Close stops the proxy and waits for all active relay connections to exit.
func (a *ActiveEgress) Close() {
	if a == nil {
		return
	}
	a.cancel()
	_ = a.ln.Close()
	a.wg.Wait()
	_ = os.Remove(a.SocketPath)
}

// Rejected returns the count of refused or rate-limited tunnel attempts.
func (a *ActiveEgress) Rejected() int64 { return a.rejected.Load() }

func (a *ActiveEgress) serve() {
	for {
		c, err := a.ln.Accept()
		if err != nil {
			return
		}
		a.wg.Add(1)
		go func(conn net.Conn) {
			defer a.wg.Done()
			defer func() { _ = conn.Close() }()
			a.handleConn(conn)
		}(c)
	}
}

func (a *ActiveEgress) allowAddrPort(addr netip.Addr, port uint16) bool {
	if !addr.IsValid() || addr.Is4In6() || port == 0 || !slices.Contains(a.policy.Ports, port) {
		return false
	}
	inGrant := false
	for _, p := range a.policy.CIDRs {
		if p.Contains(addr) {
			inGrant = true
			break
		}
	}
	if !inGrant {
		return false
	}
	for _, ex := range a.policy.ExcludedCIDRs {
		if ex.Contains(addr) {
			return false
		}
	}
	return a.destCheck(addr)
}

func (a *ActiveEgress) takeSlot(ctx context.Context) (ok, rateHit bool) {
	interval := time.Second / time.Duration(a.policy.RatePerSecond)
	for {
		a.mu.Lock()
		if a.used >= a.policy.MaxConnections {
			a.mu.Unlock()
			return false, false
		}
		now := time.Now()
		wait := time.Duration(0)
		if !a.nextAt.IsZero() && a.nextAt.After(now) {
			wait = a.nextAt.Sub(now)
		} else {
			a.nextAt = now.Add(interval)
			a.used++
			a.mu.Unlock()
			return true, false
		}
		a.mu.Unlock()

		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return false, true
		case <-t.C:
		}
	}
}

func (a *ActiveEgress) reserveAndDial(client net.Conn, host, portStr string) (net.Conn, bool) {
	addr, err := netip.ParseAddr(host)
	p64, perr := strconv.ParseUint(portStr, 10, 16)
	if err != nil || perr != nil || !a.allowAddrPort(addr.Unmap(), uint16(p64)) {
		a.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
		return nil, false
	}
	target := netip.AddrPortFrom(addr.Unmap(), uint16(p64))
	ok, rateHit := a.takeSlot(a.ctx)
	if !ok {
		a.rejected.Add(1)
		status := "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n"
		if !rateHit {
			status = "HTTP/1.1 429 Connection Limit Exceeded\r\nConnection: close\r\n\r\n"
		}
		_, _ = io.WriteString(client, status)
		return nil, false
	}
	dialer := net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: -1,
		Control: func(_, address string, _ syscall.RawConn) error {
			got, cerr := netip.ParseAddrPort(address)
			if cerr != nil || got != target || !a.allowAddrPort(got.Addr(), got.Port()) {
				return ErrBlocked
			}
			return nil
		},
	}
	remote, err := dialer.DialContext(a.ctx, "tcp", target.String())
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return nil, false
	}
	return remote, true
}

func (a *ActiveEgress) handleConn(client net.Conn) {
	stop := context.AfterFunc(a.ctx, func() { _ = client.Close() })
	defer stop()

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(io.LimitReader(client, 16<<10))
	req, err := http.ReadRequest(br)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	defer func() { _ = req.Body.Close() }()

	if req.Method != http.MethodConnect {
		// Permit non-redirected absolute HTTP proxy requests strictly to allowlisted IP:port literals.
		if req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" || req.URL.User != nil {
			a.rejected.Add(1)
			_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
			return
		}
		portStr := req.URL.Port()
		if portStr == "" {
			portStr = "80"
		}
		remote, ok := a.reserveAndDial(client, req.URL.Hostname(), portStr)
		if !ok {
			return
		}
		defer func() { _ = remote.Close() }()
		stopRemote := context.AfterFunc(a.ctx, func() { _ = remote.Close() })
		defer stopRemote()
		req.URL.Scheme, req.URL.Host, req.RequestURI, req.Close = "", "", "", true
		req.Header.Del("Proxy-Connection")
		if err := req.Write(remote); err != nil {
			return
		}
		_, _ = io.Copy(client, io.LimitReader(remote, 8<<20))
		return
	}
	host, portStr, err := net.SplitHostPort(req.Host)
	if err != nil {
		a.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	remote, ok := a.reserveAndDial(client, host, portStr)
	if !ok {
		return
	}
	defer func() { _ = remote.Close() }()
	stopRemote := context.AfterFunc(a.ctx, func() { _ = remote.Close() })
	defer stopRemote()

	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	clientSrc := io.MultiReader(io.LimitReader(br, int64(br.Buffered())), client)
	closeWrite := func(c net.Conn) {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, clientSrc)
		closeWrite(remote)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, remote)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = remote.Close()
	_ = client.Close()
}
