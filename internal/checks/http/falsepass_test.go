package http

import "testing"

func TestFrameAncestorsOverridesXFrameOptions(t *testing.T) {
	open := []cspPolicy{{"frame-ancestors": {"*"}}}
	if hasFrameProtection(open, []string{"DENY"}) {
		t.Fatal("browsers ignore X-Frame-Options when frame-ancestors is present")
	}
	if !hasFrameProtection(nil, []string{"DENY"}) || !hasFrameProtection([]cspPolicy{{"frame-ancestors": {"'none'"}}}, nil) {
		t.Fatal("real protection was not recognised")
	}
}

func TestPermissiveScriptSources(t *testing.T) {
	for name, p := range map[string]cspPolicy{
		"https scheme": {"script-src": {"https:"}},
		"http scheme":  {"default-src": {"http:"}},
		"elem":         {"script-src": {"'self'"}, "script-src-elem": {"'unsafe-inline'"}},
		"attr":         {"script-src": {"'self'"}, "script-src-attr": {"'unsafe-inline'"}},
	} {
		if len(inspectUnsafeCSP([]cspPolicy{p})) == 0 {
			t.Fatalf("%s was accepted", name)
		}
	}
	// 'strict-dynamic' makes browsers ignore scheme sources, so a nonce policy stays sound.
	ok := cspPolicy{"script-src": {"'nonce-abc'", "'strict-dynamic'", "https:"}}
	if r := inspectUnsafeCSP([]cspPolicy{ok}); len(r) != 0 {
		t.Fatalf("strict-dynamic policy flagged: %v", r)
	}
}
