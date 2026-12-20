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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/umairmd385/infraguard/internal/netaddr"
)

// ErrProviderPolicy reports invalid ProviderEgress configuration.
var ErrProviderPolicy = errors.New("invalid passive provider egress policy")

// DefaultPassiveBinaryHosts lists vetted read-only provider API hosts used by
// isolated passive binaries when relayed over ProviderEgress (SEC-REV-03).
var DefaultPassiveBinaryHosts = []string{
	"api.shodan.io",
	"search.censys.io",
	"crt.sh",
	"dns.google",
	"cloudflare-dns.com",
}

// ProviderPolicy restricts passive binary egress to allowlisted hostnames on port 443.
type ProviderPolicy struct {
	AllowedHosts   []string
	RatePerSecond  int
	MaxConnections int
	LookupFunc     func(context.Context, string) ([]netip.Addr, error)
}

// ProviderEgress exposes a Unix domain CONNECT-only HTTPS proxy enforced strictly
// against allowlisted passive provider hostnames and PublicDestination.
type ProviderEgress struct {
	SocketPath string
	allowed    map[string]bool
	ratePerSec int
	maxConns   int
	lookup     func(context.Context, string) ([]netip.Addr, error)
	ln         net.Listener
	ctx        context.Context
	cancel     context.CancelFunc

	mu       sync.Mutex
	nextAt   time.Time
	used     int
	wg       sync.WaitGroup
	rejected atomic.Int64
}

// StartProviderEgress creates an isolated Unix domain proxy enforcing ProviderPolicy.
func StartProviderEgress(ctx context.Context, sockDir string, policy ProviderPolicy) (*ProviderEgress, error) {
	if len(policy.AllowedHosts) == 0 || sockDir == "" || !filepath.IsAbs(sockDir) {
		return nil, ErrProviderPolicy
	}
	allowed := make(map[string]bool, len(policy.AllowedHosts))
	for _, h := range policy.AllowedHosts {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if host == "" || strings.ContainsAny(host, "/:@\x00 \t\r\n") {
			return nil, ErrProviderPolicy
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return nil, ErrProviderPolicy
		}
		allowed[host] = true
	}
	rate := policy.RatePerSecond
	if rate <= 0 {
		rate = 2
	}
	if rate > 50 {
		rate = 50
	}
	maxC := policy.MaxConnections
	if maxC <= 0 {
		maxC = maxConnections
	}
	if maxC > 512 {
		maxC = 512
	}
	lookup := policy.LookupFunc
	if lookup == nil {
		lookup = func(lctx context.Context, host string) ([]netip.Addr, error) {
			ips, err := net.DefaultResolver.LookupNetIP(lctx, "ip", host)
			if err != nil {
				return nil, err
			}
			return ips, nil
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	sockPath := filepath.Join(sockDir, "provider-egress.sock")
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
	pe := &ProviderEgress{
		SocketPath: sockPath,
		allowed:    allowed,
		ratePerSec: rate,
		maxConns:   maxC,
		lookup:     lookup,
		ln:         ln,
		ctx:        cctx,
		cancel:     cancel,
	}
	stopWatch := context.AfterFunc(cctx, func() { _ = ln.Close() })
	pe.wg.Add(1)
	go func() {
		defer pe.wg.Done()
		defer stopWatch()
		pe.serve()
	}()
	return pe, nil
}

// Close shuts down the provider egress proxy and removes its Unix socket.
func (p *ProviderEgress) Close() {
	if p == nil {
		return
	}
	p.cancel()
	_ = p.ln.Close()
	p.wg.Wait()
	_ = os.Remove(p.SocketPath)
}

// Rejected returns the count of refused or rate-limited provider connections.
func (p *ProviderEgress) Rejected() int64 { return p.rejected.Load() }

func (p *ProviderEgress) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go func(conn net.Conn) {
			defer p.wg.Done()
			defer func() { _ = conn.Close() }()
			p.handleConn(conn)
		}(c)
	}
}

func (p *ProviderEgress) takeSlot(ctx context.Context) bool {
	interval := time.Second / time.Duration(p.ratePerSec)
	for {
		p.mu.Lock()
		if p.used >= p.maxConns {
			p.mu.Unlock()
			return false
		}
		now := time.Now()
		if !p.nextAt.IsZero() && p.nextAt.After(now) {
			wait := p.nextAt.Sub(now)
			p.mu.Unlock()
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return false
			case <-t.C:
			}
			continue
		}
		p.nextAt = now.Add(interval)
		p.used++
		p.mu.Unlock()
		return true
	}
}

func (p *ProviderEgress) handleConn(client net.Conn) {
	stop := context.AfterFunc(p.ctx, func() { _ = client.Close() })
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
		p.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
		return
	}
	host, portStr, err := net.SplitHostPort(req.Host)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if err != nil || portStr != "443" || !p.allowed[host] {
		p.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
		return
	}

	lctx, lcancel := context.WithTimeout(p.ctx, 5*time.Second)
	addrs, lerr := p.lookup(lctx, host)
	lcancel()
	if lerr != nil || len(addrs) == 0 {
		p.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	cleanAddrs := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		u := a.Unmap()
		if !netaddr.PublicDestination(u) {
			// DNS rebinding / private IP attempt fails closed immediately.
			p.rejected.Add(1)
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
			return
		}
		cleanAddrs = append(cleanAddrs, u)
	}
	if !p.takeSlot(p.ctx) {
		p.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n")
		return
	}

	target := netip.AddrPortFrom(cleanAddrs[0], 443)
	dialer := net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: -1,
		Control: func(_, address string, _ syscall.RawConn) error {
			got, cerr := netip.ParseAddrPort(address)
			if cerr != nil || got.Port() != 443 || !slices.Contains(cleanAddrs, got.Addr()) || !netaddr.PublicDestination(got.Addr()) {
				return ErrBlocked
			}
			return nil
		},
	}
	remote, derr := dialer.DialContext(p.ctx, "tcp", target.String())
	if derr != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer func() { _ = remote.Close() }()
	stopRemote := context.AfterFunc(p.ctx, func() { _ = remote.Close() })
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
}
