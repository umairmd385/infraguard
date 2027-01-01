package assessment

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/store"
)

func TestMergePublishedRequiresVerifiedScope(t *testing.T) {
	hash := strings.Repeat("a", 64)
	p := PublishedSource{ID: "domain", Kind: "infrastructure-report", Target: "example.com", ScopeSHA256: hash}
	r, err := MergePublished(hash, nil, []PublishedSource{p})
	if err != nil || r.Status != "incomplete" || r.Sources[0].Reason != "publication_unverified" {
		t.Fatal("missing publication", err)
	}
	p.Publication = store.Result{Published: true, Digest: hash, Report: &findings.Report{
		RunID: "01234567890123456789012345678901", Execution: "complete",
		Checks: []findings.Check{{ID: "dns.resolution", Target: "other.example", State: findings.Pass, Completeness: findings.Complete}},
	}}
	r, err = MergePublished(hash, nil, []PublishedSource{p})
	if err != nil || r.Status != "incomplete" || r.Sources[0].Reason != "publication_scope_mismatch" {
		t.Fatal("scope mismatch", err)
	}
	p.Publication.Report.Checks[0].Target = p.Target
	p.Publication.Published = false
	r, err = MergePublished(hash, nil, []PublishedSource{p})
	if err != nil || r.Status != "incomplete" {
		t.Fatal("unpublished evidence accepted", err)
	}
	p.Publication.Published = true
	r, err = MergePublished(hash, nil, []PublishedSource{p})
	if err != nil || r.Status != "complete" {
		t.Fatal("complete", err)
	}
	p.Publication.Report.Checks[0].Completeness = findings.Partial
	r, err = MergePublished(hash, nil, []PublishedSource{p})
	if err != nil || r.Status != "incomplete" {
		t.Fatal("partial", err)
	}
	if _, err = MergePublished(hash, nil, []PublishedSource{p, p}); err == nil {
		t.Fatal("duplicate source")
	}
}

func TestUnifiedPolicyCoversPublishedSources(t *testing.T) {
	p := &PreparedPolicy{policy: effectivePolicy{threshold: "high", requireComplete: true, minComplete: 100, exceptions: map[string]Exception{}}}
	r := Result{Status: "incomplete", Sources: []SourceResult{{ID: "source", Status: "incomplete"}}}
	p.Apply(&r, time.Now())
	if r.Policy == nil || !r.Policy.Blocked || r.Policy.CoverageMet {
		t.Fatal("incomplete source passed policy")
	}
}

func TestHistoryRejectsUnverifiedPublication(t *testing.T) {
	p := PublishedSource{ID: "source", ScopeSHA256: strings.Repeat("a", 64)}
	r := Result{}
	if ApplyHistory(&r, []PublishedSource{p}, []HistoricalPublication{{Source: p}}) == nil {
		t.Fatal("unverified historical publication accepted")
	}
}

func TestLifecycleRequiresConclusiveReassessment(t *testing.T) {
	hash := strings.Repeat("a", 64)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	source := PublishedSource{ID: "source", Kind: "infrastructure-report", Target: "example.com", ScopeSHA256: hash}
	check := findings.Check{ID: "dns.resolution", Target: source.Target, State: findings.Pass, Completeness: findings.Complete}
	finding := findings.Finding{CheckID: check.ID, Fingerprint: hash, Asset: findings.Asset{Name: source.Target}, Severity: "high", Confidence: "high"}
	old := store.Result{Published: true, Digest: hash, Report: &findings.Report{End: now, Execution: "complete", Checks: []findings.Check{check}, Findings: []findings.Finding{finding}}}
	history := []HistoricalPublication{{Source: source, Publication: old}}
	current := source
	current.Publication = store.Result{Published: true, Digest: strings.Repeat("b", 64), Report: &findings.Report{End: now.Add(time.Hour), Execution: "complete", Checks: []findings.Check{check}}}
	result, err := MergePublished(hash, nil, []PublishedSource{current})
	if err != nil || ApplyHistory(&result, []PublishedSource{current}, history) != nil || len(result.Lifecycle) != 1 || result.Lifecycle[0].State != "resolved" {
		t.Fatal("conclusive reassessment did not resolve", err)
	}
	current.Publication.Report.Checks[0].Completeness = findings.Partial
	result, err = MergePublished(hash, nil, []PublishedSource{current})
	if err != nil || ApplyHistory(&result, []PublishedSource{current}, history) != nil || len(result.Lifecycle) != 1 || result.Lifecycle[0].State != "not_observed" {
		t.Fatal("partial reassessment resolved a finding", err)
	}
	current.Publication.Report.Checks[0].Completeness = findings.Complete
	current.Publication.Report.Findings = []findings.Finding{finding}
	result, err = MergePublished(hash, nil, []PublishedSource{current})
	if err != nil || ApplyHistory(&result, []PublishedSource{current}, history) != nil || len(result.Lifecycle) != 1 || result.Lifecycle[0].State != "reassessed" {
		t.Fatal("persistent finding not reassessed", err)
	}
}

func TestIncompleteReportGoldens(t *testing.T) {
	r := Result{Version: 1, Profile: "offline", Status: "incomplete", ManifestSHA256: "abc"}
	for format, name := range map[string]string{"csv": "incomplete.csv.golden", "jsonl": "incomplete.jsonl.golden", "markdown": "incomplete.md.golden"} {
		var b bytes.Buffer
		if err := Render(&b, format, r); err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil || !bytes.Equal(b.Bytes(), want) {
			t.Fatalf("%s differs from golden: %v", format, err)
		}
	}
}
