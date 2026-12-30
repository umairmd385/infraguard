package protection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactPreservesSourceAndPointers(t *testing.T) {
	raw := []byte(`{"password":"secret","items":[{"a/b":"private","visible":42}],"credentials":{"nested":["value"]}}`)
	original := bytes.Clone(raw)
	out, err := Redact("snapshot", raw, []string{"/items/0/a~1b"})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret", "private", "value"} {
		if bytes.Contains(out, []byte(secret)) {
			t.Fatalf("unmasked %s", secret)
		}
	}
	var export RedactedExport
	if err := json.Unmarshal(out, &export); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if !bytes.Equal(raw, original) || export.SourceSHA256 != hex.EncodeToString(sum[:]) ||
		export.Format != "infraguard-redacted-snapshot-v1" ||
		strings.Join(export.RedactedPointers, ",") != "/credentials/nested/0,/items/0/a~1b,/password" {
		t.Fatalf("unexpected export: %s", out)
	}
	if !bytes.Contains(out, []byte(`"visible":42`)) {
		t.Fatal("changed unrelated field")
	}
	second, err := Redact("snapshot", raw, []string{"/items/0/a~1b"})
	if err != nil || !bytes.Equal(out, second) {
		t.Fatal("non-deterministic export")
	}
}

func TestRedactRejectsAmbiguousOrInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		raw    string
		fields []string
	}{
		{`{"x":1,"x":2}`, nil},
		{`{"x":1}{}`, nil},
		{`{"x":1}`, []string{"/missing"}},
		{`{"x":1}`, []string{"/x", "/x"}},
		{`{"x":1}`, []string{"/~2"}},
		{`[]`, nil},
		{`{"x":` + strings.Repeat("[", 70) + "0" + strings.Repeat("]", 70) + "}", nil},
	} {
		if _, err := Redact("snapshot", []byte(tc.raw), tc.fields); err == nil {
			t.Errorf("accepted %s %v", tc.raw, tc.fields)
		}
	}
}

func TestRedactClassifiesNestedFieldsAndFreeText(t *testing.T) {
	raw := []byte(`{"SecretAccessKey":"synthetic-one","metadata":{"annotations":{"a":"synthetic-two"}},"env":[{"name":"X","value":"synthetic-three"}],"message":"github_pat_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"}`)
	out, err := Redact("snapshot", raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"synthetic-one", "synthetic-two", "synthetic-three", "github_pat_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"} {
		if bytes.Contains(out, []byte(value)) {
			t.Fatalf("presentation leaked %q", value)
		}
	}
}
