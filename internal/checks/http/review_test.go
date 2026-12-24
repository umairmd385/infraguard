package http

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/umairmd385/infraguard/internal/netguard"
)

func TestWildcardHostSources(t *testing.T) {
	for _, src := range []string{"https://*", "http://*", "*:*", "*:443", "https://*:*", "HTTPS://*/js/"} {
		for _, dir := range []string{"script-src", "default-src", "script-src-elem"} {
			p := cspPolicy{"default-src": {"'self'"}}
			p[dir] = []string{src}
			if len(inspectUnsafeCSP([]cspPolicy{p})) == 0 {
				t.Errorf("%s %s was accepted", dir, src)
			}
		}
		if hasFrameProtection([]cspPolicy{{"frame-ancestors": {src}}}, nil) {
			t.Errorf("frame-ancestors %s counted as protection", src)
		}
	}
	for _, p := range []cspPolicy{
		{"script-src": {"https://*.example.com", "https://cdn.example.com:*"}},
		{"script-src": {"'nonce-abc'", "'strict-dynamic'", "https://*"}},
	} {
		if r := inspectUnsafeCSP([]cspPolicy{p}); len(r) != 0 {
			t.Errorf("%v flagged: %v", p, r)
		}
	}
}

func TestReferrerAndHSTSValues(t *testing.T) {
	keys := func(name string, values ...string) (out []string) {
		g := &fakeGetter{
			res:  netguard.Resolution{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
			resp: netguard.Response{Status: 200, Header: map[string][]string{name: values}},
		}
		res, err := NewResponse(g).Run(context.Background(), netguard.Handle{}, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			out = append(out, f.Key)
		}
		return out
	}
	for value, want := range map[string]bool{
		"unsafe-url": true, "no-referrer, Unsafe-URL": true, "unsafe-url, bogus": true,
		"unsafe-url, no-referrer": false,
	} {
		if got := slices.Contains(keys("Referrer-Policy", value), "referrer-policy-unsafe"); got != want {
			t.Errorf("Referrer-Policy %q: unsafe=%v, want %v", value, got, want)
		}
	}
	for value, bad := range map[string]bool{
		`max-age="31536000; includeSubDomains`:  true,
		`max-age=31536000"; includeSubDomains`:  true,
		`max-age="; includeSubDomains`:          true,
		`max-age="31536000"; includeSubDomains`: false,
	} {
		if got := slices.Contains(keys("Strict-Transport-Security", value), "hsts-weak"); got != bad {
			t.Errorf("HSTS %q: weak=%v, want %v", value, got, bad)
		}
	}
}
