package findings

import (
	"slices"
	"strconv"
	"testing"
)

func TestOmittedFindingsAreCountedBySeverity(t *testing.T) {
	if MaxFindingsPerCheck != 2000 {
		t.Fatalf("per-check limit = %d, want 2000", MaxFindingsPerCheck)
	}
	var c Collector
	add := func(i int, sev string) {
		f, err := New(Input{
			CheckID: "k8s.rbac", CheckVersion: "1", Key: "k" + strconv.Itoa(i),
			Asset: Asset{Kind: "k8s_cluster", Name: "c1"}, State: Fail, Severity: sev, Confidence: "high",
			Title: "t", Impact: "i", Remediation: Remediation{General: "r"},
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Add(f)
	}
	for i := range MaxFindingsPerCheck {
		add(i, "critical")
	}
	add(MaxFindingsPerCheck, "low")
	add(MaxFindingsPerCheck+1, "high")
	add(MaxFindingsPerCheck+2, "low")
	want := []OmittedCount{{CheckID: "k8s.rbac", Severity: "high", Count: 1}, {CheckID: "k8s.rbac", Severity: "low", Count: 2}}
	got := c.Omitted()
	if got.Findings != 3 || !slices.Equal(got.ByCheck, want) {
		t.Fatalf("omitted = %+v", got)
	}
	var sum Omitted
	sum.Merge(got)
	sum.Merge(got)
	if sum.Findings != 6 || sum.ByCheck[1].Count != 4 || got.ByCheck[1].Count != 2 {
		t.Fatalf("merge = %+v (source %+v)", sum, got)
	}
}

func TestReportRefusesOmittedBreakdownOverTheTotal(t *testing.T) {
	o := Omitted{Findings: 1, ByCheck: []OmittedCount{{CheckID: "k8s.rbac", Severity: "high", Count: 2}}}
	if o.validByCheck() {
		t.Fatal("breakdown may not exceed the total")
	}
}
