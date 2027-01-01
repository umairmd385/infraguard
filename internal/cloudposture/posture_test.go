package cloudposture

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDeclaredFactsAndBinding(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"version":1,"provider":"azure","target":"sub-1","exported_at":"2026-01-02T12:00:00Z","resources":[{"id":"storage-1","type":"storage-account","facts":{"public_blob_access":true,"secure_transport":true,"encryption_enabled":null}}]}`)
	r, err := Assess(raw, "azure", "sub-1", now)
	if err != nil || !r.Incomplete || len(r.Checks) != 3 {
		t.Fatalf("result=%+v err=%v", r, err)
	}
	states := map[string]string{}
	for _, c := range r.Checks {
		states[c.Fact] = c.State
	}
	if states["public_blob_access"] != "fail" || states["secure_transport"] != "pass" || states["encryption_enabled"] != "unknown" {
		t.Fatal(states)
	}
	if _, err = Assess(raw, "azure", "other", now); err == nil {
		t.Fatal("accepted wrong target")
	}
	if _, err = Assess(raw, "azure", "sub-1", now.Add(25*time.Hour)); err == nil {
		t.Fatal("accepted stale snapshot")
	}
	duplicate := strings.Replace(string(raw), `"version":1`, `"version":1,"version":1`, 1)
	if _, err = Assess([]byte(duplicate), "azure", "sub-1", now); err == nil {
		t.Fatal("accepted duplicate key")
	}
}

func TestUnsupportedResourcesRemainIncomplete(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	raw, _ := json.Marshal(Snapshot{Version: 1, Provider: "gcp", Target: "project", ExportedAt: now, Resources: []Resource{{ID: "r", Type: "unrecognized", Facts: map[string]*bool{}}}})
	r, err := Assess(raw, "gcp", "project", now)
	if err != nil || !r.Incomplete || r.Unsupported != 1 || len(r.Checks) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestRuleIDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules() {
		if seen[r.ID] || r.ID == "" || r.Remediation == "" {
			t.Fatalf("invalid rule %+v", r)
		}
		seen[r.ID] = true
	}
}

func FuzzSnapshot(f *testing.F) {
	f.Add([]byte(`{"version":1,"provider":"gcp","target":"p","exported_at":"2026-01-02T12:00:00Z","resources":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxSnapshot {
			t.Skip()
		}
		_, _ = Assess(raw, "gcp", "p", time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC))
	})
}
