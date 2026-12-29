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
