package netguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Provider limits from docs/design/RESOURCE-LIMITS.md (M3+).
const (
	MaxProviderResponseBytes = 8 << 20 // 8 MiB fixed
	MaxProviderPages         = 100     // 100 pages fixed
)

var providerHosts = map[string]string{
	"shodan": "api.shodan.io",
	"censys": "search.censys.io",
}

// ProviderResponse is one bounded HTTPS response from an allowlisted passive provider.
type ProviderResponse struct {
	Status    int
	Body      []byte
	Truncated bool
}

// ProviderGet makes one TLS-verified HTTP/1.1 GET request against an allowlisted
// passive provider endpoint on behalf of a passive run handle. Query values and
// headers (e.g. API keys) are never written to the audit ledger.
func (g *Guard) ProviderGet(ctx context.Context, h Handle, provider, endpointPath string, query url.Values, headers map[string]string) (ProviderResponse, error) {
	host, ok := providerHosts[provider]
	op := "provider:" + provider
	got, err := perform(ctx, g, h, op, func(ctx context.Context) (ProviderResponse, error) {
		if !ok || !strings.HasPrefix(endpointPath, "/") || strings.ContainsAny(endpointPath, "?#\r\n\x00") ||
			strings.Contains(endpointPath, "//") {
			return ProviderResponse{}, g.refuse(h.h.check, h.h.asset, op)
		}
		if g.run.Activity() != "passive" || g.run.Network() != "provider" || !slices.Contains(g.run.Providers(), provider) {
			return ProviderResponse{}, g.refuse(h.h.check, h.h.asset, op)
		}
		if !g.take(g.providerReqs, provider, MaxProviderPages) {
			return ProviderResponse{}, ErrTargetBudget
		}

		addrs, err := g.resolveProvider(ctx, h.h, host)
		if err != nil {
			return ProviderResponse{}, err
		}
		if !g.permit(addrs) {
			return ProviderResponse{}, ErrBlocked
		}
		addr := addrs[0]

		budgetKey := "provider:" + provider
		conn, done, tcp, err := g.connectHost(ctx, h.h, addr, host, budgetKey, MaxProviderPages, nil)
		if err != nil {
			return ProviderResponse{}, err
		}
		defer done()

		sent, err := g.budget(ctx, limit{"http", g.rates.http},
			limit{"http provider " + provider, g.rates.httpEach}, limit{"http address " + addr.String(), g.rates.httpEach})
		if err != nil {
			return ProviderResponse{}, err
		}
		defer sent()

		reqURL := &url.URL{Scheme: "https", Host: host, Path: endpointPath}
		if len(query) > 0 {
			reqURL.RawQuery = query.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL.String(), nil)
		if err != nil {
			return ProviderResponse{}, ErrHTTP
		}
		req.Host = host
		req.Close = true
		req.Header.Set("User-Agent", "infraguard")
		req.Header.Set("Accept", "application/json")
		for k, v := range headers {
			if strings.ContainsAny(k+v, "\r\n\x00") {
				return ProviderResponse{}, ErrHTTP
			}
			req.Header.Set(k, v)
		}

		act, err := g.begin(h.h, "provider", map[string]string{
			"connection": tcp,
			"provider":   provider,
			"path":       endpointPath,
		})
		if err != nil {
			return ProviderResponse{}, err
		}
		if err := g.mayAct(ctx, h.h); err != nil {
			return ProviderResponse{}, errors.Join(err, act.end("not-sent"))
		}
		if err := req.Write(conn); err != nil {
			return ProviderResponse{}, errors.Join(ErrHTTP, act.end(interrupted(ctx, err, "failed")))
		}
		sent()

		r := bufio.NewReader(io.LimitReader(conn, MaxProviderResponseBytes+maxHeader))
		resp, err := http.ReadResponse(r, req)
		if err != nil {
			return ProviderResponse{}, errors.Join(ErrHTTP, act.end(interrupted(ctx, err, "invalid")))
		}
		defer func() { _ = resp.Body.Close() }()

		// Never follow redirects off-host or across endpoints (SCANNER-ADAPTER-SPEC).
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return ProviderResponse{}, errors.Join(ErrHTTP, act.end("redirect_refused", "status", strconv.Itoa(resp.StatusCode)))
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxProviderResponseBytes+1))
		if readErr != nil {
			return ProviderResponse{}, errors.Join(ErrHTTP, act.end(interrupted(ctx, readErr, "incomplete")))
		}
		truncated := len(body) > MaxProviderResponseBytes
		if truncated {
			body = body[:MaxProviderResponseBytes]
		}
		outcome := "response"
		if truncated {
			outcome = "truncated"
		}
		if err := act.end(outcome, "status", strconv.Itoa(resp.StatusCode)); err != nil {
			return ProviderResponse{}, err
		}
		return ProviderResponse{Status: resp.StatusCode, Body: body, Truncated: truncated}, nil
	})
	if err == nil {
		h.complete(op, strconv.Itoa(got.Status))
	}
	return got, err
}

func (g *Guard) resolveProvider(ctx context.Context, h *handle, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		ans, err := g.resolve(ctx, h, host, qtype)
		if err != nil {
			return nil, err
		}
		for _, rec := range ans.Records {
			if a, err := netip.ParseAddr(rec.Value); err == nil {
				addrs = append(addrs, a.Unmap())
			}
		}
	}
	if len(addrs) == 0 {
		return nil, ErrDNS
	}
	return addrs, nil
}
