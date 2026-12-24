package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

// trustChains runs both evaluators on snapshots and correlates the reports,
// after a JSON round trip as correlate reads them from disk.
func trustChains(t *testing.T, trust string) []AttackChain {
	t.Helper()
	extra := ""
	if trust != "" {
		extra = `,"iam_role_trust":[` + trust + `]`
	}
	aws, err := infra.ParseAWSSnapshot([]byte(`{"iam_admin_roles":["ci"]` + extra + `}`))
	if err != nil {
		t.Fatal(err)
	}
	ac, af := infra.EvaluateAWS("123456789012", []string{"aws-iam"}, aws)
	k8s, err := infra.ParseK8sSnapshot([]byte(`{"workloads":[{"namespace":"a","name":"deployment/api","service_account_names":["api"],"run_as_non_root":true}],
		"service_accounts":[{"namespace":"a","name":"api","role_arn":"arn:aws:iam::123456789012:role/ci"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	kc, kf := infra.EvaluateK8s("eks", []string{"k8s-workloads"}, k8s)
	var reports []findings.Report
	raw, _ := json.Marshal([]findings.Report{{Checks: kc, Findings: kf}, {Checks: ac, Findings: af}})
	if err := json.Unmarshal(raw, &reports); err != nil {
		t.Fatal(err)
	}
	var out []AttackChain
	for _, c := range AnalyzeAttackPaths(reports).Chains {
		if strings.HasPrefix(c.ID, "chain.k8s-irsa-") {
			out = append(out, c)
		}
	}
	return out
}

func TestIRSAUnknownTrustIsOnlyPossible(t *testing.T) {
	for name, trust := range map[string]string{
		"no trust data":   "",
		"unevaluated":     `{"role":"ci","subjects":[],"unevaluated":true}`,
		"fields missing":  `{"role":"ci"}`,
		"other role only": `{"role":"other","subjects":[],"unevaluated":false}`,
	} {
		c := trustChains(t, trust)
		if len(c) != 1 || !strings.HasPrefix(c[0].Title, "Possible: ") || !strings.Contains(c[0].Summary, "trust policy was not checked") {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestIRSAChainFollowsTheTrustPolicy(t *testing.T) {
	entry := func(subject string) string {
		return `{"role":"ci","subjects":["` + subject + `"],"unevaluated":false}`
	}
	for _, subject := range []string{"system:serviceaccount:a:api", "system:serviceaccount:a:*", "system:serviceaccount:*:ap?", "*"} {
		c := trustChains(t, entry(subject))
		if len(c) != 1 || strings.HasPrefix(c[0].Title, "Possible") || !strings.Contains(c[0].Summary, "trust policy allows") {
			t.Errorf("%s: %+v", subject, c)
		}
	}
	for _, subject := range []string{"system:serviceaccount:a:other", "system:serviceaccount:b:*", "system:serviceaccount:a:ap", "system:serviceaccount:A:api"} {
		if c := trustChains(t, entry(subject)); len(c) != 0 {
			t.Errorf("%s: chain for a subject the role does not trust: %+v", subject, c)
		}
	}
	if c := trustChains(t, `{"role":"ci","subjects":[],"unevaluated":false}`); len(c) != 0 {
		t.Errorf("role trusting no service account: %+v", c)
	}
}
