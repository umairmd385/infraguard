package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestHTMLFilterScriptMatchesCSP(t *testing.T) {
	r := baseReport(t)
	for i := range r.Checks {
		if r.Checks[i].ID != "http.response" {
			r.Checks[i].State = "PASS"
		}
	}
	r.Findings = append(r.Findings, makeFinding(t, "http.response", "cookie:a", "high", "<script>alert(1)</script>", "Impact.", "Fix.", nil, nil, nil))
	var b bytes.Buffer
	if err := RenderHTML(&b, r); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	_, script, ok := strings.Cut(html, "<script>")
	if !ok {
		t.Fatal("missing local filter script")
	}
	script, _, ok = strings.Cut(script, "</script>")
	if !ok || script != reportFilterScript {
		t.Fatal("unexpected script bytes")
	}
	hash := sha256.Sum256([]byte(script))
	if !strings.Contains(html, "'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") {
		t.Fatal("CSP does not authorize the exact local script")
	}
	for _, want := range []string{"Executive summary", "data-severity=\"high\"", "resource-search", "finding-search", "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatal("unescaped finding")
	}
}
