package findings

import (
	"strings"
	"testing"
	"time"
)

func TestSnapshotItemEvidence(t *testing.T) {
	e, err := NewEvidence("snapshot_item", map[string]string{"pointer": "/workloads/0",
		"automount_sa_token": "true", "name": "token=abc123def456"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if e.Data["automount_sa_token"] != "true" || strings.Contains(e.Data["name"], "abc123def456") {
		t.Fatalf("%v", e.Data)
	}
	for name, data := range map[string]map[string]string{
		"no pointer":         {"name": "a"},
		"unknown key":        {"pointer": "/x", "password": "a"},
		"unknown annotation": {"pointer": "/x", "annotation.example.com/x": "a"},
	} {
		if _, err := NewEvidence("snapshot_item", data, time.Time{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
