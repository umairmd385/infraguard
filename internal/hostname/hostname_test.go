package hostname

import (
	"strings"
	"testing"
)

func TestCanonicalAccepts(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":      "example.com",
		"Example.COM.":     "example.com",
		"api.example.com":  "api.example.com",
		"bücher.example":   "xn--bcher-kva.example",
		"xn--bcher-kva.de": "xn--bcher-kva.de",
	} {
		got, err := Canonical(in)
		if err != nil || got != want {
			t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestCanonicalRejects(t *testing.T) {
	for _, in := range []string{
		"", ".", "..", "example..com", "example.com..", "*.example.com",
		"user@example.com", "example.com:443", "exa%6dple.com", "ex ample.com",
		"http://example.com", "example.com/path", "-bad.example", "bad-.example",
		"under_score.example", "localhost.123",
		"127.0.0.1", "2130706433", "0x7f.1", "0x7f000001", "010.0.0.1", "127.1",
		"::1", "[::1]", "fe80::1%eth0", "１２７.０.０.１",
		strings.Repeat("a", 64) + ".example",
		strings.Repeat("a.", 127) + "example",
	} {
		if got, err := Canonical(in); err == nil {
			t.Errorf("Canonical(%q) = %q, want error", in, got)
		}
	}
}

func FuzzCanonical(f *testing.F) {
	for _, s := range []string{"example.com", "bücher.example", "0x7f.1", "a..b", "xn--"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := Canonical(in)
		if err != nil {
			return
		}
		again, err := Canonical(got)
		if err != nil || again != got {
			t.Fatalf("not idempotent: %q -> %q -> %q, %v", in, got, again, err)
		}
		if len(got) > 253 || strings.ContainsAny(got, " :/@%[]*_") || strings.ToLower(got) != got {
			t.Fatalf("unsafe canonical form %q from %q", got, in)
		}
	})
}

// A name is accepted only in a form that is accepted again. Compatibility
// characters can map to labels that break the rules once encoded.
func TestRefusesNamesWhoseCanonicalFormIsNotAName(t *testing.T) {
	for _, in := range []string{"0ℵ", "0ℵ.example.com", "a.0ℵ.example.com", "example.0ℵ"} {
		if got, err := Canonical(in); err == nil {
			t.Errorf("Canonical(%q) = %q, want error", in, got)
		}
	}
	// The same character where the encoded label is valid stays accepted.
	if got, err := Canonical("ℵ0.example.com"); err != nil || got != "xn--0-zhc.example.com" {
		t.Errorf("%q %v", got, err)
	}
}
