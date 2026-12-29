package infra

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestWorkloadRuleFixtures(t *testing.T) {
	raw, err := os.ReadFile("testdata/workload-rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		ID     string         `json:"id"`
		Unsafe bool           `json:"unsafe"`
		Result findings.State `json:"result"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	rules := WorkloadRules()
	if len(cases) != len(rules) {
		t.Fatal("fixture catalogue mismatch")
	}
	seen := map[string]bool{}
	for _, rule := range rules {
		if seen[rule.ID] || rule.Version == "" || rule.Title == "" || rule.RequiredEvidence == "" ||
			rule.Remediation == "" || rule.Limitations == "" || len(rule.References) == 0 {
			t.Fatalf("incomplete rule: %+v", rule)
		}
		seen[rule.ID] = true
	}
	for _, tc := range cases {
		if !seen[tc.ID] {
			t.Fatalf("unknown or duplicate fixture %s", tc.ID)
		}
		delete(seen, tc.ID)
		safe := !tc.Unsafe
		for _, test := range []struct {
			value                 *bool
			collected, applicable bool
			want                  findings.State
		}{
			{&tc.Unsafe, true, true, tc.Result},
			{&safe, true, true, findings.Pass},
			{nil, true, true, findings.Unknown},
			{nil, false, true, findings.Skipped},
			{nil, true, false, findings.NotApplicable},
		} {
			if got := EvaluateWorkloadRule(tc.ID, test.value, test.collected, test.applicable); got != test.want {
				t.Errorf("%s got %s want %s", tc.ID, got, test.want)
			}
		}
	}
	if EvaluateWorkloadRule("unknown", nil, true, true) != findings.Error {
		t.Fatal("unknown rule accepted")
	}
	rules[0].References[0] = "modified"
	if WorkloadRules()[0].References[0] == "modified" {
		t.Fatal("catalogue is mutable")
	}
}

func TestMissingWorkloadEvidenceDoesNotAssertRoot(t *testing.T) {
	s, err := ParseK8sSnapshot([]byte(`{"workloads":[{"namespace":"default","name":"pod/test"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := workloadRuleState(&s, 0, "k8s-root-container", false); got != findings.Unknown {
		t.Fatalf("missing evidence: %s", got)
	}
	_, fs := EvaluateK8s("cluster", []string{"k8s-workloads"}, s)
	for _, f := range fs {
		if f.Key == "k8s-root-container:default/pod/test" {
			t.Fatal("missing field produced a root warning")
		}
	}
}

func TestWorkloadFindingsMatchCatalogue(t *testing.T) {
	snap, err := ParseK8sSnapshot([]byte(`{"workloads":[{"namespace":"app","name":"pod/test","replicas":1,
      "privileged":true,"host_namespace":true,"run_as_non_root":false,"host_path_mounts":true,
      "automount_sa_token":true,"writable_rootfs":true,"exposed_ai_port":true,"service_account_names":["default"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, fs := EvaluateK8s("cluster", []string{"k8s-workloads"}, snap)
	rules := map[string]WorkloadRule{}
	for _, rule := range WorkloadRules() {
		rules[rule.ID] = rule
	}
	for _, f := range fs {
		id, _, _ := strings.Cut(f.Key, ":")
		rule, ok := rules[id]
		if !ok || f.Severity != rule.Severity || f.State != rule.FindingState {
			t.Errorf("finding %s disagrees with catalogue", f.Key)
		}
		delete(rules, id)
	}
	if len(rules) != 0 {
		t.Fatalf("rules without findings: %v", rules)
	}
}
