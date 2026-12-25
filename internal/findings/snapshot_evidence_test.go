package findings

import (
	"errors"
	"fmt"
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

// Findings outlive their snapshot evidence; evidence of other types keeps its rule.
func TestSnapshotEvidenceOverTheTotalIsLeftOut(t *testing.T) {
	item := func(typ string) Evidence {
		data := map[string]string{"pointer": "/x", "name": strings.Repeat("n", MaxEvidence-40)}
		if typ != "snapshot_item" {
			data = map[string]string{"name": "n", "value": strings.Repeat("v", MaxEvidence-40)}
		}
		e, err := NewEvidence(typ, data, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	snapshot, dns := item("snapshot_item"), item("dns_record")
	var list []Finding
	for i := range 1536 {
		f := finding(t, "large", fmt.Sprintf("k%04d", i))
		f.Evidence = []Evidence{snapshot, snapshot, snapshot, snapshot, snapshot, snapshot, snapshot, snapshot}
		list = append(list, f)
	}
	var c Collector
	if c.AddRun(list) {
		t.Fatal("a finding was refused")
	}
	with, total := 0, 0
	for _, f := range c.Findings() {
		if len(f.Evidence) > 0 {
			with++
		}
		total += f.EvidenceSize()
	}
	if len(c.Findings()) != len(list) || with == 0 || total > MaxEvidenceTotal ||
		c.Omitted().Findings != 0 || c.Omitted().Evidence != 8*(len(list)-with) {
		t.Fatalf("%d kept, %d with evidence of %d bytes, omitted %+v", len(c.Findings()), with, total, c.Omitted())
	}

	for name, evidence := range map[string][]Evidence{"other": {dns}, "mixed": {snapshot, dns}} {
		full := Collector{evidence: MaxEvidenceTotal}
		f := finding(t, "large", name)
		f.Evidence = evidence
		if err := full.Add(f); !errors.Is(err, ErrOmitted) || full.Omitted().Findings != 1 || full.Omitted().Evidence != 0 {
			t.Errorf("%s: %v, omitted %+v", name, err, full.Omitted())
		}
	}
	// A finding left out by another limit is not also counted for its evidence.
	full := Collector{evidence: MaxEvidenceTotal, perCheck: map[string]int{}, seen: map[string]bool{}}
	f := list[0]
	full.perCheck[f.CheckID+"\x00"+f.Asset.Name] = MaxFindingsPerCheck
	if err := full.Add(f); !errors.Is(err, ErrOmitted) || full.Omitted().Findings != 1 || full.Omitted().Evidence != 0 {
		t.Errorf("at both limits: %v, omitted %+v", err, full.Omitted())
	}
}
