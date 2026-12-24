package report

import (
	"slices"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

func TestIRSAChainNeedsARealEdge(t *testing.T) {
	aws := func(account, principal string) []findings.Finding {
		s, err := infra.ParseAWSSnapshot([]byte(`{"iam_escalation_paths":[{"principal":"` + principal + `","action":"iam:PassRole"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, f := infra.EvaluateAWS(account, []string{"aws-iam"}, s)
		return f
	}
	k8s, err := infra.ParseK8sSnapshot([]byte(`{"workloads":[{"namespace":"a","name":"deployment/api","service_account_names":["api"],"run_as_non_root":true}],
		"service_accounts":[{"namespace":"a","name":"api","role_arn":"arn:aws:iam::123456789012:role/path/ci"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, kf := infra.EvaluateK8s("eks", []string{"k8s-workloads"}, k8s)

	chain := func(awsFinds []findings.Finding) *AttackChain {
		a := AnalyzeAttackPaths([]findings.Report{{Findings: kf}, {Findings: awsFinds}})
		for i := range a.Chains {
			if a.Chains[i].ID == "chain.k8s-irsa-to-iam-escalation:123456789012:role/ci" {
				return &a.Chains[i]
			}
		}
		return nil
	}
	edge := aws("123456789012", "role/ci")
	c := chain(edge)
	if c == nil || len(c.EvidenceIDs) != 2 || !slices.Contains(c.EvidenceIDs, edge[0].ID) {
		t.Fatalf("missing chain: %+v", c)
	}
	for name, finds := range map[string][]findings.Finding{
		"other role":    aws("123456789012", "role/other"),
		"user not role": aws("123456789012", "user/ci"),
		"other account": aws("999999999999", "role/ci"),
	} {
		if chain(finds) != nil {
			t.Errorf("%s: chain without an edge", name)
		}
	}
}

func TestIRSAChainMatchesAnAdministratorRole(t *testing.T) {
	aws, err := infra.ParseAWSSnapshot([]byte(`{"iam_admin_roles":["ci"]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, af := infra.EvaluateAWS("123456789012", []string{"aws-iam"}, aws)
	k8s, err := infra.ParseK8sSnapshot([]byte(`{"workloads":[{"namespace":"a","name":"deployment/api","service_account_names":["api"],"run_as_non_root":true}],
		"service_accounts":[{"namespace":"a","name":"api","role_arn":"arn:aws:iam::123456789012:role/ci"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, kf := infra.EvaluateK8s("eks", []string{"k8s-workloads"}, k8s)
	a := AnalyzeAttackPaths([]findings.Report{{Findings: kf}, {Findings: af}})
	for _, c := range a.Chains {
		if c.ID == "chain.k8s-irsa-to-iam-escalation:123456789012:role/ci" && c.Severity == "critical" && len(c.EvidenceIDs) == 2 {
			return
		}
	}
	t.Fatalf("no chain: %+v", a.Chains)
}

func TestIRSAChainSeesAnSSOReservedAdminRole(t *testing.T) {
	const role = "AWSReservedSSO_AdministratorAccess_0123456789abcdef"
	aws, err := infra.ParseAWSSnapshot([]byte(`{"iam_admin_roles":["` + role + `"]}`)) // trust not collected
	if err != nil {
		t.Fatal(err)
	}
	ac, af := infra.EvaluateAWS("123456789012", []string{"aws-iam"}, aws)
	k8s, err := infra.ParseK8sSnapshot([]byte(`{"workloads":[{"namespace":"a","name":"deployment/api","service_account_names":["api"],"run_as_non_root":true}],
		"service_accounts":[{"namespace":"a","name":"api","role_arn":"arn:aws:iam::123456789012:role/` + role + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, kf := infra.EvaluateK8s("eks", []string{"k8s-workloads"}, k8s)
	a := AnalyzeAttackPaths([]findings.Report{{Findings: kf}, {Checks: ac, Findings: af}})
	for _, c := range a.Chains {
		if c.ID == "chain.k8s-irsa-to-iam-escalation:123456789012:role/"+role && c.Title == "Possible: Kubernetes Workload Runs With an Administrator IAM Role" && len(c.EvidenceIDs) == 1 {
			return
		}
	}
	t.Fatalf("no chain: %+v", a.Chains)
}
