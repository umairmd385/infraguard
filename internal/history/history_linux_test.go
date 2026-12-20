//go:build linux

package history

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/store"
)

func readSecondHash(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	last := lines[len(lines)-1]
	_, rest, _ := strings.Cut(last, `"hash":"`)
	h, _, _ := strings.Cut(rest, `"`)
	return h
}

func TestListVerifiesRunsAndFlagsTampered(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	createPublished := func(runByte string, start time.Time) string {
		runID := strings.Repeat(runByte, 16)
		r, err := store.Create(context.Background(), root, runID, func() time.Time { return start })
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if err := r.Audit("authorization", map[string]string{"activity": "baseline", "network": "public"}); err != nil {
			t.Fatal(err)
		}
		rep := mkReport(t, runByte, start, "complete", "no_findings", []findings.Check{passCheck("dns.resolution")}, nil)
		rep.AuditHead = findings.AuditHead{Seq: 2, Hash: readSecondHash(t, filepath.Join(root, runID, "audit.jsonl"))}
		if _, err := r.Publish(rep); err != nil {
			t.Fatal(err)
		}
		return runID
	}

	id1 := createPublished("11", t0)
	id2 := createPublished("22", t0.Add(time.Hour))
	// Tamper id2 report.json so store.Inspect rejects it -> List must report Published=false.
	rep2Path := filepath.Join(root, id2, "report.json")
	if err := os.Chmod(rep2Path, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(rep2Path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(b), `"dev"`, `"tam"`, 1)
	if err := os.WriteFile(rep2Path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	list, err := List(root)
	if err != nil || len(list) != 2 {
		t.Fatalf("List got %v (len=%d), want 2", err, len(list))
	}
	byID := map[string]RunRecord{}
	for _, rec := range list {
		byID[rec.RunID] = rec
	}
	if !byID[id1].Published || byID[id2].Published || byID[id2].Reason == "" {
		t.Fatalf("expected %s published and %s unverified with reason, got %+v", id1, id2, byID)
	}
}
