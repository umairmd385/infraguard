package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

func claimFindings(t *testing.T, aws, k8s string) []findings.Report {
	t.Helper()
	a, err := infra.ParseAWSSnapshot([]byte(aws))
	if err != nil {
		t.Fatal(err)
	}
	_, af := infra.EvaluateAWS("123456789012", []string{"aws-iam", "aws-vpc"}, a)
	k, err := infra.ParseK8sSnapshot([]byte(k8s))
	if err != nil {
		t.Fatal(err)
	}
	_, kf := infra.EvaluateK8s("prod", []string{"k8s-workloads"}, k)
	return []findings.Report{{Findings: af}, {Findings: kf}}
}

const privilegedSystemPod = `{"workloads": [{"namespace": "kube-system", "name": "kube-proxy", "privileged": true}]}`

// An open port and a privileged pod somewhere else are two findings, not a path
// from one to the other, and a port number does not show what is listening.
func TestAnOpenAIPortClaimsOnlyWhatWasSeen(t *testing.T) {
	got := AnalyzeAttackPaths(claimFindings(t,
		`{"iam_escalation_paths": [{"principal": "ci", "action": "iam:PassRole"}],
		  "security_groups": [{"id": "sg-1", "ingress_world": true, "ports": [8000]}]}`,
		privilegedSystemPod))
	var c *AttackChain
	for i := range got.Chains {
		if got.Chains[i].ID == "chain.shadow-ai-abuse" {
			c = &got.Chains[i]
		}
	}
	if c == nil {
		t.Fatalf("no chain: %+v", got.Chains)
	}
	if len(c.EvidenceIDs) != 1 || c.Severity != "high" || !slices.Equal(c.Layers, []string{"cloud"}) {
		t.Errorf("claims more than the open port: %+v", c)
	}
	for _, claim := range []string{"Unauthenticated", "Lateral", "Pivot", "extraction"} {
		if strings.Contains(c.Title+" "+c.Summary, claim) {
			t.Errorf("claims %q: %s / %s", claim, c.Title, c.Summary)
		}
	}
	if !strings.Contains(c.Summary, "did not check what is listening") {
		t.Errorf("summary = %q", c.Summary)
	}
}

func TestEveryPortOpenIsNotAnAIFinding(t *testing.T) {
	got := AnalyzeAttackPaths(claimFindings(t,
		`{"security_groups": [{"id": "sg-1", "ingress_world": true, "all_ports": true}]}`, privilegedSystemPod))
	for _, c := range got.Chains {
		if c.ID == "chain.shadow-ai-abuse" {
			t.Errorf("%+v", c)
		}
	}
}

// Findings that merely occur together are labelled as a possibility.
func TestAnUnverifiedCombinationSaysSo(t *testing.T) {
	reports := claimFindings(t,
		`{"iam_escalation_paths": [{"principal": "ci", "action": "iam:PassRole"}]}`, privilegedSystemPod)
	edge, err := findings.New(findings.Input{CheckID: "http.response", CheckVersion: "1", Key: "hsts-missing",
		Asset: findings.Asset{Kind: "domain", Name: "a.example.com"}, State: findings.Fail, Severity: "medium",
		Confidence: "high", Title: "T", Impact: "I.", Verification: "V.", Remediation: findings.Remediation{General: "F."}})
	if err != nil {
		t.Fatal(err)
	}
	got := AnalyzeAttackPaths(append(reports, findings.Report{Findings: []findings.Finding{edge}}))
	if len(got.Chains) == 0 {
		t.Fatal("no chain")
	}
	for _, c := range got.Chains {
		if !strings.HasPrefix(c.Title, "Possible: ") || !strings.Contains(c.Summary, "has not checked that these findings are connected") {
			t.Errorf("%s: %q / %q", c.ID, c.Title, c.Summary)
		}
	}
}
