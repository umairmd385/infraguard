package http

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

type fakeGetter struct {
	res       netguard.Resolution
	resErr    error
	resp      netguard.Response
	getErr    error
	seenAddrs []netip.Addr
}

func (f *fakeGetter) Resolve(context.Context, netguard.Handle) (netguard.Resolution, error) {
	return f.res, f.resErr
}

func (f *fakeGetter) Get(_ context.Context, _ netguard.Handle, addr netip.Addr) (netguard.Response, error) {
	f.seenAddrs = append(f.seenAddrs, addr)
	return f.resp, f.getErr
}

func findingKeys(res engine.Result) []string {
	out := make([]string, len(res.Findings))
	for i, f := range res.Findings {
		out[i] = f.Key
	}
	return out
}

func TestHTTPResponseStates(t *testing.T) {
	const target = "example.com"
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")

	baseHeaders := func() map[string][]string {
		return map[string][]string{
			"Content-Type":              {"text/html; charset=utf-8"},
			"Strict-Transport-Security": {"max-age=31536000; includeSubDomains"},
			"X-Content-Type-Options":    {"nosniff"},
			"Referrer-Policy":           {"strict-origin-when-cross-origin"},
			"Content-Security-Policy":   {"default-src 'self'; script-src 'self' 'nonce-r4nd0m' 'unsafe-inline'; frame-ancestors 'none'"},
		}
	}

	run := func(status int, hdrs map[string][]string) (engine.Result, []netip.Addr, error) {
		g := &fakeGetter{
			res:  netguard.Resolution{Addresses: []netip.Addr{ip1, ip2}},
			resp: netguard.Response{Status: status, Proto: "HTTP/1.1", Header: hdrs},
		}
		res, err := NewResponse(g).Run(context.Background(), netguard.Handle{}, target)
		return res, g.seenAddrs, err
	}

	t.Run("hardened html and 5xx json pass with first address only", func(t *testing.T) {
		res, seen, err := run(200, baseHeaders())
		if err != nil || res.State != findings.Pass || !slices.Equal(seen, []netip.Addr{ip1}) {
			t.Fatalf("html pass: %+v seen=%v err=%v", res, seen, err)
		}

		// JSON / 503 needs neither CSP nor framing protection, and 5xx alone is never a finding.
		jsonHdrs := map[string][]string{
			"Content-Type":              {"application/json"},
			"Strict-Transport-Security": {"max-age=15552000; includeSubDomains"},
			"X-Content-Type-Options":    {"nosniff"},
			"Referrer-Policy":           {"no-referrer"},
		}
		res, _, err = run(503, jsonHdrs)
		if err != nil || res.State != findings.Pass {
			t.Fatalf("json 503 pass: %+v err=%v", res, err)
		}
	})

	t.Run("redirect rules only on 3xx and relative vs sanitized downgrade", func(t *testing.T) {
		// Relative 302 passes controls if security headers are set.
		h := baseHeaders()
		h["Location"] = []string{"/login?next=home"}
		res, _, err := run(302, h)
		if err != nil || res.State != findings.Pass {
			t.Fatalf("relative redirect: %+v %v", res, err)
		}

		// 200 with Location http://... is NOT a redirect response (IG-M2P-R2-04).
		h2 := baseHeaders()
		h2["Location"] = []string{"http://other.example/path"}
		res, _, err = run(200, h2)
		if err != nil || slices.Contains(findingKeys(res), "redirect-downgrade") {
			t.Fatalf("200 should not trigger redirect-downgrade: %v", findingKeys(res))
		}

		// 301 with http:// foreign redirect + planted secret creds/query/fragment -> FAIL and stripped.
		h3 := baseHeaders()
		h3["Location"] = []string{"http://user:SECRET_REDIRECT_PASS@foreign.example/cb?tok=SECRET_QUERY_TOK#SECRET_FRAG"}
		res, _, err = run(301, h3)
		if err != nil || res.State != findings.Fail || !slices.Contains(findingKeys(res), "redirect-downgrade") {
			t.Fatalf("redirect downgrade: %+v %v", res, err)
		}
		blob, _ := json.Marshal(res)
		for _, secret := range []string{"SECRET_REDIRECT_PASS", "SECRET_QUERY_TOK", "SECRET_FRAG", "/cb"} {
			if strings.Contains(string(blob), secret) {
				t.Fatalf("redirect artifact leaked %q: %s", secret, blob)
			}
		}
		if !strings.Contains(string(blob), "http://foreign.example") {
			t.Fatalf("expected sanitized host in evidence: %s", blob)
		}
	})

	t.Run("hsts variants and header whitespace before colon rejected", func(t *testing.T) {
		// Malformed header whitespace before colon never satisfies control.
		h := baseHeaders()
		delete(h, "Strict-Transport-Security")
		h["Strict-Transport-Security "] = []string{"max-age=31536000; includeSubDomains"}
		res, _, err := run(200, h)
		if err != nil || !slices.Contains(findingKeys(res), "hsts-missing") {
			t.Fatalf("whitespace header name: %v", findingKeys(res))
		}

		// Malformed HSTS value.
		h2 := baseHeaders()
		h2["Strict-Transport-Security"] = []string{"max-age=notanumber"}
		res, _, err = run(200, h2)
		if err != nil || !slices.Contains(findingKeys(res), "hsts-weak") {
			t.Fatalf("malformed HSTS: %v", findingKeys(res))
		}

		// Too short HSTS.
		h3 := baseHeaders()
		h3["Strict-Transport-Security"] = []string{"max-age=3600; includeSubDomains"}
		res, _, err = run(200, h3)
		if err != nil || !slices.Contains(findingKeys(res), "hsts-weak") {
			t.Fatalf("short HSTS: %v", findingKeys(res))
		}

		// Missing includeSubDomains.
		h4 := baseHeaders()
		h4["Strict-Transport-Security"] = []string{"max-age=31536000"}
		res, _, err = run(200, h4)
		if err != nil || !slices.Contains(findingKeys(res), "hsts-no-subdomains") {
			t.Fatalf("no subdomains: %v", findingKeys(res))
		}
	})

	t.Run("csp report-only vs strict-dynamic vs multiple enforced policies and framing", func(t *testing.T) {
		// Report-Only never satisfies CSP missing or framing.
		h := baseHeaders()
		delete(h, "Content-Security-Policy")
		h["Content-Security-Policy-Report-Only"] = []string{"default-src 'none'; frame-ancestors 'none'"}
		res, _, err := run(200, h)
		keys := findingKeys(res)
		if err != nil || !slices.Contains(keys, "csp-missing") || !slices.Contains(keys, "framing-unprotected") {
			t.Fatalf("report-only: %v %v", keys, err)
		}

		// IG-M2P-R2-04: 'strict-dynamic' alone does NOT suppress 'unsafe-inline' without nonce/hash.
		h2 := baseHeaders()
		h2["Content-Security-Policy"] = []string{"script-src 'strict-dynamic' 'unsafe-inline'; frame-ancestors 'none'"}
		res, _, err = run(200, h2)
		if err != nil || !slices.Contains(findingKeys(res), "csp-unsafe") {
			t.Fatalf("strict-dynamic alone should not suppress unsafe-inline: %v", findingKeys(res))
		}

		// Second enforced CSP header is unsafe while first is clean -> all enforced evaluated.
		h3 := baseHeaders()
		h3["Content-Security-Policy"] = []string{
			"default-src 'self'; frame-ancestors 'self'",
			"script-src 'self' 'unsafe-eval'",
		}
		res, _, err = run(200, h3)
		if err != nil || !slices.Contains(findingKeys(res), "csp-unsafe") {
			t.Fatalf("second enforced CSP should be flagged: %v", findingKeys(res))
		}

		// Split framing policy header + strict script header must NOT flag csp-unsafe.
		hSplit := baseHeaders()
		hSplit["Content-Security-Policy"] = []string{
			"default-src 'self'; script-src 'self'",
			"frame-ancestors 'none'",
		}
		res, _, err = run(200, hSplit)
		if err != nil || res.State != findings.Pass {
			t.Fatalf("split CSP policies should pass: %+v %v", res, err)
		}

		// Conflicting X-Frame-Options does not satisfy framing protection.
		h4 := baseHeaders()
		h4["Content-Security-Policy"] = []string{"default-src 'self'"}
		h4["X-Frame-Options"] = []string{"DENY", "SAMEORIGIN"}
		res, _, err = run(200, h4)
		if err != nil || !slices.Contains(findingKeys(res), "framing-unprotected") {
			t.Fatalf("conflicting XFO: %v", findingKeys(res))
		}
	})

	t.Run("disclosures, cookies, CRLF injection, and zero secret leakage", func(t *testing.T) {
		h := baseHeaders()
		h["Server"] = []string{"nginx/1.24.0"}
		h["X-Powered-By"] = []string{"PHP/8.2.12"}
		h["X-Debug-Token"] = []string{"SECRET_DEBUG_TOKEN_123"}
		h["X-Runtime"] = []string{"0.042"}
		h["X-Evil-Ctrl"] = []string{"ok\r\nInjected: bad"}
		h["Set-Cookie"] = []string{
			"theme=light; Path=/",
			"session_id=SECRET_SESSION_VALUE_999; Path=/",
			"__Host-auth=SECRET_HOST_AUTH_777; Secure; HttpOnly",
		}
		res, _, err := run(200, h)
		if err != nil || res.State != findings.Warning {
			t.Fatalf("got %+v %v", res, err)
		}
		keys := findingKeys(res)
		for _, want := range []string{
			"disclosure-server-version",
			"disclosure-debug",
			"cookie-no-secure",
			"cookie-no-httponly",
			"cookie-no-samesite",
		} {
			if !slices.Contains(keys, want) {
				t.Errorf("missing %q in %v", want, keys)
			}
		}
		// Collector requires unique fingerprints within one check run.
		var col findings.Collector
		for _, f := range res.Findings {
			if err := col.Add(f); err != nil {
				t.Fatalf("collector rejected finding %q: %v", f.Key, err)
			}
		}
		blob, _ := json.Marshal(res)
		for _, secret := range []string{"SECRET_DEBUG_TOKEN_123", "SECRET_SESSION_VALUE_999", "SECRET_HOST_AUTH_777", "theme"} {
			if strings.Contains(string(blob), secret) {
				t.Fatalf("secret or non-sensitive cookie leaked %q in %s", secret, blob)
			}
		}
	})

	t.Run("truncated oversized security header or cookie returns UNKNOWN instead of PASS", func(t *testing.T) {
		h := baseHeaders()
		pad := strings.Repeat(" https://a.example", 600) // > 8 KiB
		h["Content-Security-Policy"] = []string{"default-src 'self'; img-src" + pad + "; frame-ancestors 'none'"}
		res, _, err := run(200, h)
		if err != nil || res.State != findings.Unknown || res.Reason != "truncated_evidence" {
			t.Fatalf("expected UNKNOWN truncated_evidence header, got %+v %v", res, err)
		}

		hc := baseHeaders()
		hc["Set-Cookie"] = []string{"session=" + strings.Repeat("x", findings.MaxEvidence) + "; Secure; HttpOnly; SameSite=Strict"}
		res, _, err = run(200, hc)
		if err != nil || res.State != findings.Unknown || res.Reason != "truncated_evidence" {
			t.Fatalf("expected UNKNOWN truncated_evidence cookie, got %+v %v", res, err)
		}
	})

	t.Run("errors on untrusted or blocked targets and registry compatibility", func(t *testing.T) {
		gErr := &fakeGetter{
			res:    netguard.Resolution{Addresses: []netip.Addr{ip1}},
			getErr: netguard.ErrUntrusted,
		}
		if _, err := NewResponse(gErr).Run(context.Background(), netguard.Handle{}, target); err == nil {
			t.Fatal("expected error on ErrUntrusted")
		}
		gBlocked := &fakeGetter{res: netguard.Resolution{Blocked: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}}
		if _, err := NewResponse(gBlocked).Run(context.Background(), netguard.Handle{}, target); err == nil {
			t.Fatal("expected error on blocked address")
		}
		reg, err := engine.NewRegistry(engine.Registration{ID: "http.response", Check: NewResponse(gErr)})
		if err != nil || len(reg.Checks()) != 1 {
			t.Fatalf("registry: %v", err)
		}
	})
}
