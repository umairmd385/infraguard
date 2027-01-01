package assessment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/intelligence"
)

func TestPolicyExceptionsAndCoverage(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	entries := []intelligence.Entry{{Source: "cloud", Resource: "r", Rule: "rule", Severity: "high", Confidence: "high"}}
	id := intelligence.FindingID(entries[0])
	p := effectivePolicy{threshold: "high", requireComplete: true, minComplete: 100, criticality: map[string]string{"cloud": "high"}, exceptions: map[string]Exception{
		id: {FindingID: id, Approval: "review-1", ApprovedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)},
	}}
	sources := []SourceResult{{ID: "cloud", Status: "complete"}}
	d := p.decide(entries, sources, false, now)
	if d.Blocked || len(d.Accepted) != 1 || !entries[0].Accepted || entries[0].Criticality != "high" {
		t.Fatalf("%+v %+v", d, entries)
	}
	entries[0].Accepted = false
	d = p.decide(entries, sources, true, now.Add(2*time.Hour))
	if !d.Blocked || len(d.Violations) != 1 || len(d.Accepted) != 0 {
		t.Fatalf("%+v", d)
	}
	d = p.decide(entries, []SourceResult{{Status: "incomplete"}}, true, now)
	if d.CoverageMet || !d.Blocked {
		t.Fatalf("%+v", d)
	}
}

func TestRenderEscapesAndLimits(t *testing.T) {
	e := intelligence.Entry{Source: "s", Resource: "=1+1<script>alert(1)</script>", Rule: "rule", Severity: "high", Confidence: "high", Evidence: "ref"}
	r := Result{Version: 1, Profile: "offline", Status: "incomplete", Intelligence: intelligence.Build([]intelligence.Entry{e})}
	for _, format := range []string{"json", "html", "sarif", "markdown", "csv", "junit", "jsonl"} {
		var b bytes.Buffer
		if err := Render(&b, format, r); err != nil || b.Len() == 0 {
			t.Fatalf("%s: %v", format, err)
		}
		if format == "html" && strings.Contains(b.String(), "<script>alert(1)</script>") {
			t.Fatal("unescaped HTML")
		}
		if format == "csv" && !strings.Contains(b.String(), "'=1+1") {
			t.Fatal("spreadsheet formula not neutralized")
		}
		if format == "json" && !json.Valid(b.Bytes()) {
			t.Fatal("invalid JSON")
		}
	}
	b := limitedBuffer{limit: 2}
	if _, err := b.Write([]byte("abc")); err == nil {
		t.Fatal("missing size limit")
	}
	if err := Render(&bytes.Buffer{}, "other", r); err == nil {
		t.Fatal("accepted unsupported format")
	}
}

func TestManifestAndBaseline(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("safe manifest reads require Linux")
	}
	dir := t.TempDir()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	write := func(name string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("cloud.json", map[string]any{"version": 1, "provider": "azure", "target": "sub", "exported_at": now, "resources": []any{
		map[string]any{"id": "store", "type": "storage-account", "facts": map[string]bool{"public_blob_access": true, "secure_transport": true, "encryption_enabled": true}},
	}})
	write("manifest.json", Manifest{Version: 1, Profile: "cloud", Sources: []Source{{ID: "azure", Kind: "azure", Path: "cloud.json", Target: "sub"}}})
	r, err := Load(filepath.Join(dir, "manifest.json"), now)
	if err != nil || r.Status != "complete" || len(r.Intelligence.Risks) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	write("baseline.json", r)
	write("cloud.json", map[string]any{"version": 1, "provider": "azure", "target": "sub", "exported_at": now, "resources": []any{
		map[string]any{"id": "store", "type": "storage-account", "facts": map[string]bool{"public_blob_access": false, "secure_transport": true, "encryption_enabled": true}},
	}})
	current, err := Load(filepath.Join(dir, "manifest.json"), now)
	if err != nil {
		t.Fatal(err)
	}
	cmp, err := CompareFile(filepath.Join(dir, "baseline.json"), current)
	if err != nil || len(cmp.Changes) != 1 || cmp.Changes[0].State != "resolved" || cmp.BaselineVerified {
		t.Fatalf("%+v %v", cmp, err)
	}
	current.Status = "incomplete"
	cmp, err = CompareFile(filepath.Join(dir, "baseline.json"), current)
	if err != nil || cmp.Changes[0].State != "not_observed" {
		t.Fatalf("%+v %v", cmp, err)
	}
	write("manifest.json", Manifest{Version: 1, Profile: "cloud", Sources: []Source{{ID: "azure", Kind: "azure", Path: "../outside", Target: "sub"}}})
	if _, err = Load(filepath.Join(dir, "manifest.json"), now); err == nil {
		t.Fatal("accepted traversal")
	}
}

func TestPolicyInheritanceAndCycles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("safe policy reads require Linux")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("base.json", `{"version":1,"threshold":"critical","criticality":{"cloud":"high"}}`)
	write("child.json", `{"version":1,"extends":"base.json","threshold":"medium","criticality":{"cloud":"low"}}`)
	p, err := loadPolicy(dir, "child.json", time.Now())
	if err != nil || p.threshold != "medium" || p.criticality["cloud"] != "low" || len(p.digests) != 2 {
		t.Fatalf("%+v %v", p, err)
	}
	write("base.json", `{"version":1,"extends":"child.json"}`)
	if _, err = loadPolicy(dir, "child.json", time.Now()); err == nil {
		t.Fatal("accepted cycle")
	}
	write("base.json", `{"version":1,"Version":1}`)
	if _, err = loadPolicy(dir, "base.json", time.Now()); err == nil {
		t.Fatal("accepted ambiguous keys")
	}
}

func TestCancellationBeforeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := LoadContext(ctx, "unused", time.Now(), 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if _, err := LoadContext(context.Background(), "unused", time.Now(), 5); err == nil {
		t.Fatal("accepted invalid worker count")
	}
}
