package cli

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

// The catalogue must describe exactly what the evaluators emit.
func TestCatalogueMatchesEveryFinding(t *testing.T) {
	rules := map[string]infra.Rule{}
	for _, r := range infra.Rules() {
		if _, again := rules[r.ID]; again {
			t.Errorf("%s listed twice", r.ID)
		}
		rules[r.ID] = r
		if r.Version == "" || r.CheckID == "" || r.Provider == "" || r.ResourceType == "" || r.Title == "" || r.Description == "" ||
			r.RequiredEvidence == "" || r.Applicability == "" || r.Remediation == "" || r.Limitations == "" || len(r.References) == 0 ||
			len(r.Severities) == 0 || r.Severity != r.Severities[0] || len(r.States) == 0 {
			t.Errorf("incomplete rule: %+v", r)
		}
	}
	raised := map[string]bool{}
	for _, f := range everyRuleFindings(t) {
		id, _, _ := strings.Cut(f.Key, ":")
		r, ok := rules[id]
		if !ok {
			t.Errorf("%s is not in the catalogue", f.Key)
			continue
		}
		raised[id] = true
		if f.CheckID != r.CheckID || !slices.Contains(r.Severities, f.Severity) || !slices.Contains(r.States, f.State) {
			t.Errorf("%s: %s %s %s disagrees with the catalogue %s %v %v", f.Key, f.CheckID, f.Severity, f.State, r.CheckID, r.Severities, r.States)
		}
	}
	if got, want := slices.Sorted(maps.Keys(raised)), slices.Sorted(maps.Keys(rules)); !slices.Equal(got, want) {
		t.Errorf("raised %v, catalogued %v", got, want)
	}
}

// What a rule of a weaker attachment or namespace emits is catalogued too.
func TestCatalogueCoversReducedSeverities(t *testing.T) {
	aws, err := infra.ParseAWSSnapshot([]byte(`{"security_groups":[
		{"id":"sg-a","default_vpc":true,"ingress_world":true,"all_ports":true,"ports":[],"port_ranges":[],"interfaces":0},
		{"id":"sg-b","default_vpc":false,"ingress_world":true,"all_ports":false,"ports":[22,6333,6379,1234],"port_ranges":[],"interfaces":0}],
		"ec2_instances":[{"id":"i-1","imdsv1_enabled":true,"public_ip":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, list := infra.EvaluateAWS("123456789012", []string{"aws-vpc"}, aws)
	k8s, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{"powers_recorded":true},"rbac_bindings":[
		{"name":"rb/a/x","subject":"User:u","powers":[{"power":"exec","limited":true},{"power":"impersonate","limited":true},{"power":"kubelet"}]},
		{"name":"crb/y","subject":"User:v","powers":[{"power":"bind","limited":true},{"power":"exec","limited":true}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, more := infra.EvaluateK8s("c1", []string{"k8s-rbac"}, k8s)
	rules := map[string]infra.Rule{}
	for _, r := range infra.Rules() {
		rules[r.ID] = r
	}
	if len(list) < 6 || len(more) < 3 {
		t.Fatalf("fixtures raised %d and %d", len(list), len(more))
	}
	for _, f := range append(list, more...) {
		id, _, _ := strings.Cut(f.Key, ":")
		r := rules[id]
		if !slices.Contains(r.Severities, f.Severity) || !slices.Contains(r.States, f.State) {
			t.Errorf("%s: %s %s not in %v %v", f.Key, f.Severity, f.State, r.Severities, r.States)
		}
	}
}

// Negative, missing and conflicting evidence, over every module.
func TestRulesOnCleanMissingAndConflictingEvidence(t *testing.T) {
	all := []string{"k8s-workloads", "k8s-rbac", "k8s-network"}
	evaluate := func(aws, k8s, host string) ([]findings.Check, []findings.Finding) {
		a, err := infra.ParseAWSSnapshot([]byte(aws))
		if err != nil {
			t.Fatal(err)
		}
		k, err := infra.ParseK8sSnapshot([]byte(k8s))
		if err != nil {
			t.Fatal(err)
		}
		h, err := infra.ParseHostSnapshot([]byte(host))
		if err != nil {
			t.Fatal(err)
		}
		checks, list := infra.EvaluateAWS("123456789012", []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}, a)
		c2, l2 := infra.EvaluateK8s("c1", all, k)
		c3, l3 := infra.EvaluateHost("h1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, h)
		return append(append(checks, c2...), c3...), append(append(list, l2...), l3...)
	}

	checks, list := evaluate(`{}`, `{}`, `{}`)
	if len(list) != 0 {
		t.Errorf("findings from no evidence: %v", list)
	}
	for _, c := range checks {
		if c.State == findings.Pass {
			t.Errorf("%s passed with no evidence", c.ID)
		}
	}

	_, list = evaluate(`{"root_mfa_enabled":true,"root_access_keys_active":false,"iam_users":[],"iam_escalation_paths":[],"iam_admin_roles":[],
		"s3_buckets":[{"name":"b","public_access_block":true,"public_policy":false}],"security_groups":[],"ec2_instances":[],
		"cloud_trails":[{"name":"t","multi_region":true,"log_file_validation":true,"is_logging":true}]}`,
		`{"workloads":[{"namespace":"a","name":"w","privileged":false,"host_namespace":false,"run_as_non_root":true,"host_path_mounts":false,
		"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["s"]}],"rbac_bindings":[],"network_policies":[]}`,
		`{"docker_daemon":{"unencrypted_tcp":false,"icc_enabled":false,"no_new_privileges":true},"containers":[],
		"sysctl":{"kptr_restrict":2,"suid_dumpable":0},"ssh":{"permit_root_login":false,"password_authentication":false}}`)
	if len(list) != 0 {
		t.Errorf("findings from a clean snapshot: %v", list)
	}

	// Two records of one workload that disagree: the unsafe one is not hidden.
	checks, list = evaluate(`{}`, `{"workloads":[
		{"namespace":"a","name":"w","privileged":false,"host_namespace":false,"run_as_non_root":true,"host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["s"]},
		{"namespace":"a","name":"w","privileged":true,"host_namespace":false,"run_as_non_root":true,"host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["s"]}]}`, `{}`)
	if !slices.ContainsFunc(list, func(f findings.Finding) bool { return strings.HasPrefix(f.Key, "k8s-privileged-pod:") }) {
		t.Error("conflicting evidence hid the unsafe value")
	}
	for _, c := range checks {
		if c.ID == "k8s.workloads" && c.State == findings.Pass {
			t.Error("conflicting evidence passed")
		}
	}
}
