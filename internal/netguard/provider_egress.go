package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// ErrNoProviderHost reports a run whose consented providers have no host that a
// passive scanner may be relayed to.
var ErrNoProviderHost = errors.New("no consented provider has a host for passive scanners")

// StartProviderEgress opens, in the private directory sockDir, the proxy of one
// sandboxed passive check. It accepts CONNECT to port 443 of the API hosts of
// the providers the run consented to by name, and nothing else. A tool that is
// itself the provider (subfinder, amass) has no host of its own: consent to run
// it is not consent to every source it knows.
func (g *Guard) StartProviderEgress(ctx context.Context, h Handle, sockDir string) (_ *Egress, failed error) {
	defer h.note(&failed)
	if err := g.healthy(); err != nil {
		return nil, err
	}
	op := ""
	if h.h != nil {
		op = "sandbox:" + strings.TrimPrefix(h.h.check, "discovery.")
	}
	if err := g.use(h, op); err != nil {
		return nil, err
	}
	if g.run.Activity() != "passive" || g.run.Network() != "provider" {
		return nil, g.refuse(h.h.check, h.h.asset, op)
	}
	hosts := map[string]string{} // host to provider
	for _, p := range g.run.Providers() {
		if host, ok := providerHosts[p]; ok {
			hosts[host] = p
		}
	}
	if len(hosts) == 0 {
		return nil, ErrNoProviderHost
	}
	return g.serveEgress(ctx, h, op, sockDir, func(e *Egress, c *proxyClient) { e.provider(c, hosts) })
}

func (e *Egress) provider(client *proxyClient, hosts map[string]string) {
	req, ok := e.request(client)
	if !ok {
		return
	}
	defer func() { _ = req.Body.Close() }()
	if req.Method != http.MethodConnect {
		e.refuse(client, "405 Method Not Allowed", "request", netip.AddrPort{})
		return
	}
	host, port, err := net.SplitHostPort(req.Host)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	provider, consented := hosts[host]
	if err != nil || port != "443" || !consented {
		e.refuse(client, "403 Forbidden", "host", netip.AddrPort{})
		return
	}
	key := "provider:" + provider // shared with ProviderGet
	if e.spent(key) {
		e.failure(client, ErrTargetBudget)
		return
	}
	ctx, settle := e.attend(client)
	defer settle()
	remote, err := e.providerConnection(ctx, host, provider, key)
	switch {
	case settle():
		if remote != nil {
			_ = remote.Close()
		}
		e.failure(client, errDeparted)
	case err != nil:
		e.failure(client, err)
	default:
		e.tunnel(client, remote)
	}
}

func (e *Egress) providerConnection(ctx context.Context, host, provider, key string) (net.Conn, error) {
	addrs, err := e.providerAddresses(ctx, host)
	if err != nil {
		return nil, err
	}
	// One forbidden address blocks the name (S03, S04).
	if !e.g.permit(addrs) {
		return nil, ErrBlocked
	}
	// The relay cannot see requests inside TLS, so a tunnel is paced as one
	// request, before its connection waits for the TCP rate.
	sent, err := e.g.budget(ctx, limit{"http", e.g.rates.http},
		limit{"http provider " + provider, e.g.rates.httpEach}, limit{"http address " + addrs[0].String(), e.g.rates.httpEach})
	if err != nil {
		return nil, err
	}
	sent()
	remote, _, err := e.dial(ctx, netip.AddrPortFrom(addrs[0], e.g.port), key)
	if errors.Is(err, ErrConnect) {
		return nil, errUntried // a provider is not the target: its silence is no result
	}
	return remote, err
}

// providerAddresses asks the run's own resolver, once per run and type.
func (e *Egress) providerAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, e.g.run.Settings().Assessment.OperationTimeout)
	defer cancel()
	var addrs []netip.Addr
	for _, typ := range []string{"A", "AAAA"} {
		e.g.counts.logical.Add(1)
		ans, err := e.g.lookup(ctx, e.h, host, typ)
		if err != nil {
			return nil, err
		}
		for _, r := range ans.Records {
			a, err := netip.ParseAddr(r.Value)
			if err != nil {
				return nil, ErrDNS
			}
			if a = a.Unmap(); !slices.Contains(addrs, a) {
				addrs = append(addrs, a)
			}
		}
	}
	if len(addrs) == 0 {
		return nil, ErrDNS
	}
	return addrs, nil
}
