//go:build linux && !infraguard_testchecks

package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestCorrelateTextLabelsAccepted(t *testing.T) {
	f, err := findings.New(findings.Input{
		CheckID: "k8s.workloads", CheckVersion: "1", Key: "k8s-exposed-ai-service:ml/vllm",
		Asset: findings.Asset{Kind: "k8s_cluster", Name: "prod"},
		State: findings.Fail, Severity: "high", Confidence: "high",
		Title: "T", Impact: "I.", Verification: "V.",
		Remediation: findings.Remediation{General: "Fix."},
	})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	rep := findings.Report{
		SchemaVersion: findings.SchemaVersion, ToolVersion: "dev", RunID: strings.Repeat("ab", 16),
		Activity: "kubernetes", Network: "local",
		TrustStore: "debian-ca-certificates", TrustStoreSHA256: strings.Repeat("1", 64),
		Modules: []string{"k8s-workloads"}, NotAssessed: []string{"k8s-rbac", "k8s-network"},
		Digests: map[string]string{"config": strings.Repeat("0", 64), "exceptions": strings.Repeat("2", 64)},
		Policy:  findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:   at, End: at.Add(time.Second), Execution: "complete", Outcome: "findings",
		Coverage: findings.Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1},
		Checks: []findings.Check{{ID: "k8s.workloads", Version: "1", Target: "prod", State: findings.Fail,
			Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
			Observations: []findings.Observation{{ID: "prod", Status: findings.Observed}}}},
	}
	for _, accepted := range []bool{false, true} {
		f.Acceptance = nil
		if accepted {
			f.Acceptance = &findings.Acceptance{ExceptionID: "EX-1", NotAfter: "2027-01-01T00:00:00Z"}
		}
		rep.Findings = []findings.Finding{f}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		code, out, errs := run(env(nil), "correlate", "--reports", file(t, string(raw)))
		if code != ExitOK {
			t.Fatalf("accepted=%t: exit %d %s", accepted, code, errs)
		}
		want := []string{"findings=1 accepted=0", "chains=1] k8s-exposed-ai-service"}
		if accepted {
			want = []string{"findings=1 accepted=1", "chains=1 accepted] k8s-exposed-ai-service"}
		}
		contains(t, out, want...)
	}
}
