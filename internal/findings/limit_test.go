package findings

import (
	"fmt"
	"testing"
)

func TestOneCheckMayHoldTheWholeRunLimit(t *testing.T) {
	var c Collector
	for i := range MaxFindings + 3 {
		f, err := New(Input{CheckID: "k8s.workloads", CheckVersion: "1", Key: fmt.Sprintf("k8s-root-container:a/%d", i),
			Asset: Asset{Kind: "k8s_cluster", Name: "c"}, State: Warning, Severity: "medium", Confidence: "high",
			Title: "t", Impact: "i", Verification: "v", Remediation: Remediation{General: "g"}})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Add(f)
	}
	if got, left := len(c.Findings()), c.Omitted().Findings; got != 2000 || left != 3 {
		t.Fatalf("kept %d, omitted %d", got, left)
	}
}
