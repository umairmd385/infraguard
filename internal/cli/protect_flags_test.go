package cli

import "testing"

func TestProtectRedactionFlags(t *testing.T) {
	f, ok := parseProtect([]string{"redact", "--kind", "snapshot", "--in", "a", "--out", "b", "--field", "/a", "--field=/b"})
	if !ok || len(f.fields) != 2 || f.key != "" {
		t.Fatal("valid redaction rejected")
	}
	for _, args := range [][]string{
		{"redact", "--kind", "snapshot", "--in", "a", "--out", "b", "--key", "key"},
		{"seal", "--kind", "snapshot", "--in", "a", "--out", "b", "--key", "key", "--field", "/a"},
		{"redact", "--kind", "snapshot", "--in", "a", "--out", "b", "--field"},
	} {
		if _, ok := parseProtect(args); ok {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestProtectVaultSelectors(t *testing.T) {
	for _, kind := range []string{"stored", "ledger"} {
		if _, ok := parseProtect([]string{"open", "--kind", kind, "--in", "input", "--out", "output", "--vault", "vault"}); !ok {
			t.Fatal("vault open rejected", kind)
		}
	}
	for _, args := range [][]string{
		{"seal", "--kind", "snapshot", "--in", "a", "--out", "b", "--vault", "v"},
		{"open", "--kind", "snapshot", "--in", "a", "--out", "b", "--vault", "v"},
		{"open", "--kind", "stored", "--in", "a", "--out", "b", "--vault", "v", "--key", "k"},
	} {
		if _, ok := parseProtect(args); ok {
			t.Fatal("accepted ambiguous vault selector", args)
		}
	}
}
