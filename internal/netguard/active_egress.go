package netguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
)

const opActiveEgress = "active:egress"

// maxForwardedResponse bounds the response to one plain HTTP request.
const maxForwardedResponse = 8 << 20

// StartActiveEgress opens, in the private directory sockDir, the proxy of one
// active check (ADR-0003). It reaches only the handle's own asset, which is in
// the run's scope and must have passed VerifyControl in this run: a scoped
// range, or the addresses a scoped name was pinned to then. Exclusions, the
// grant's ranges and ports and the destination policy apply on top.
func (g *Guard) StartActiveEgress(ctx context.Context, h Handle, sockDir string) (_ *Egress, failed error) {
	defer h.note(&failed)
	if err := g.healthy(); err != nil {
		return nil, err
	}
	if err := g.use(h, opActiveEgress); err != nil {
		return nil, err
	}
	g.mu.Lock()
	pinned := g.pinned[h.h.asset]
	g.mu.Unlock()
	if len(pinned) == 0 {
		return nil, ErrControlProof
	}
	return g.serveEgress(ctx, h, opActiveEgress, sockDir, func(e *Egress, c *proxyClient) { e.active(c, pinned) })
}

// pin keeps the first verified addresses of an active target for the whole run
// (ADR-0010) and returns them. For a range it only marks it verified.
func (g *Guard) pin(asset string, addrs []netip.Addr) []netip.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pinned == nil {
		g.pinned = map[string][]netip.Addr{}
	}
	if g.pinned[asset] == nil {
		g.pinned[asset] = slices.Clone(addrs)
	}
	return slices.Clone(g.pinned[asset])
}

// activeDestination reports whether an active check of asset may connect to to.
func (g *Guard) activeDestination(asset string, pinned []netip.Addr, to netip.AddrPort) bool {
	if !slices.Contains(g.run.GrantPorts(), to.Port()) {
		return false
	}
	if p, err := netip.ParsePrefix(asset); err == nil {
		if !p.Contains(to.Addr()) || !g.run.AllowsAddressTarget(to.Addr()) {
			return false
		}
	} else if !slices.Contains(pinned, to.Addr()) {
		return false
	}
	return g.permit([]netip.Addr{to.Addr()})
}

// active serves CONNECT, and plain requests for an absolute http URL, to IP
// literals only: the proxy resolves nothing for an active scanner.
func (e *Egress) active(client *proxyClient, pinned []netip.Addr) {
	req, ok := e.request(client)
	if !ok {
		return
	}
	defer func() { _ = req.Body.Close() }()
	connect := req.Method == http.MethodConnect
	host, port := "", ""
	if connect {
		var err error
		if host, port, err = net.SplitHostPort(req.Host); err != nil {
			e.refuse(client, "400 Bad Request", "request", netip.AddrPort{})
			return
		}
	} else {
		if req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" || req.URL.User != nil {
			e.refuse(client, "405 Method Not Allowed", "request", netip.AddrPort{})
			return
		}
		if host, port = req.URL.Hostname(), req.URL.Port(); port == "" {
			port = "80"
		}
	}
	addr, aerr := netip.ParseAddr(host)
	number, perr := strconv.ParseUint(port, 10, 16)
	if aerr != nil || perr != nil {
		e.refuse(client, "403 Forbidden", "not-an-address", netip.AddrPort{})
		return
	}
	to := netip.AddrPortFrom(addr.Unmap(), uint16(number))
	if !e.g.activeDestination(e.h.asset, pinned, to) {
		e.refuse(client, "403 Forbidden", "destination", to)
		return
	}
	if !connect && !e.g.take(e.g.requests, e.h.asset, e.g.maxRequests) {
		e.failure(client, ErrTargetBudget)
		return
	}
	ctx, settle := e.attend(client)
	defer settle()
	remote, id, err := e.dial(ctx, to, e.h.asset)
	if err != nil {
		if settle() {
			err = errDeparted
		}
		e.failure(client, err)
		return
	}
	if connect {
		if settle() {
			_ = remote.Close()
			e.failure(client, errDeparted)
			return
		}
		e.tunnel(client, remote)
		return
	}
	defer func() { _ = remote.Close() }()
	defer context.AfterFunc(e.ctx, func() { _ = remote.Close() })()
	if err := e.forward(ctx, settle, client, req, remote, id, to.Addr()); err != nil {
		e.failure(client, err)
	}
}

// forward sends one plain HTTP request, paced and recorded as the guard's own
// are, and copies the response back. An error means that nothing was sent. A
// request or response that did not go through whole leaves the handle
// unfinished. ctx and settle are those of attend.
func (e *Egress) forward(ctx context.Context, settle func() bool, client *proxyClient, req *http.Request, remote net.Conn, tcp string, addr netip.Addr) error {
	sent, err := e.g.budget(ctx, limit{"http", e.g.rates.http},
		limit{"http name " + e.h.asset, e.g.rates.httpEach}, limit{"http address " + addr.String(), e.g.rates.httpEach})
	if err != nil {
		return err
	}
	defer sent()
	request, err := e.g.begin(e.h, "http", map[string]string{"connection": tcp})
	if err != nil {
		return err
	}
	err = e.g.mayAct(ctx, e.h)
	if settle() && err == nil {
		err = errDeparted
	}
	if err != nil {
		_ = request.end("not-sent")
		return err
	}
	req.URL.Scheme, req.URL.Host, req.RequestURI, req.Close = "", "", "", true
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	werr := req.Write(remote)
	sent()
	if werr != nil {
		_ = request.end(interrupted(e.ctx, werr, "failed"))
		Handle{e.h}.note(&werr)
		return nil
	}
	// The request is out; a client that leaves now ends the connection too.
	waiting, settled := e.attend(client)
	defer settled()
	defer context.AfterFunc(waiting, func() { _ = remote.Close() })()
	outcome, rerr := "response", relayResponse(client, remote, req)
	if rerr != nil {
		outcome = interrupted(e.ctx, rerr, "incomplete")
		Handle{e.h}.note(&rerr)
	} else {
		e.served.Add(1)
	}
	_ = request.end(outcome) // a failure ends the guard, and this proxy with it
	return nil
}

// relayResponse copies the response to req as it arrives. An error means that it
// was not received, or not passed on, whole.
func relayResponse(client io.Writer, remote io.Reader, req *http.Request) error {
	lim := &io.LimitedReader{R: remote, N: maxForwardedResponse}
	copied := io.TeeReader(lim, client)
	br := bufio.NewReader(copied)
	resp, err := http.ReadResponse(br, req)
	for err == nil && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp, err = http.ReadResponse(br, req) // after an interim response, the real one
	}
	switch {
	case err != nil:
		_, _ = io.Copy(io.Discard, copied) // the scanner may still read what this does not
		return err
	case resp.StatusCode == http.StatusSwitchingProtocols:
		return ErrHTTP // what follows is not relayed
	}
	_, err = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err == nil && lim.N == 0 {
		err = errors.New("response over the limit")
	}
	return err
}
