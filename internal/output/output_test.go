package output

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedactRemovesSecretShapes(t *testing.T) {
	const s = "SEEDSECRET"
	for _, in := range []string{
		"password=" + s,
		"api_key: " + s,
		`"token":"` + s + `"`,
		"Authorization: Bearer " + s,
		"https://user:" + s + "@example.com/x",
		"https://example.com/x?sig=" + s,
		"client_secret=" + s + " trailing",
		"-----BEGIN PRIVATE KEY-----\n" + s + "\n-----END PRIVATE KEY-----",
	} {
		if got := Redact(in); strings.Contains(got, s) {
			t.Errorf("Redact(%q) = %q, secret survived", in, got)
		}
	}
	if got := Redact("AKIAABCDEFGHIJKLMNOP"); strings.Contains(got, "ABCDEFGHIJ") {
		t.Errorf("access key id survived: %q", got)
	}
}

func TestRedactKeepsOrdinaryText(t *testing.T) {
	in := "assessment.concurrency: must be between 1 and 10"
	if got := Redact(in); got != in {
		t.Errorf("Redact changed ordinary text: %q", got)
	}
}

func TestCleanStripsControlAndBidiCharacters(t *testing.T) {
	got := Clean("a\x1b[31mb\r\nc\x00d‮e\u009bf")
	for _, r := range got {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '‮' {
			t.Fatalf("control rune %U survived in %q", r, got)
		}
	}
}

func TestLineRedactsCleansAndBounds(t *testing.T) {
	var b bytes.Buffer
	New(&b).Line("password=%s %s\x1b", "SEEDSECRET", strings.Repeat("é", 5000))
	out := b.String()
	if strings.Contains(out, "SEEDSECRET") || strings.Contains(out, "\x1b") {
		t.Fatalf("unsafe output: %q", out[:80])
	}
	if len(out) > MaxLine+1 || !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("length %d not bounded to one line", len(out))
	}
	if !strings.Contains(out, "é") || strings.ContainsRune(out, '�') {
		t.Fatal("truncation split a rune")
	}
}

func TestRedactKeepsOwnAuthorizationMessages(t *testing.T) {
	in := "authorization: grant NOT VERIFIED: this build cannot verify grants"
	if got := Redact(in); got != in {
		t.Errorf("own diagnostic mangled: %q", got)
	}
}
