package infra

import (
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func checkByID(t *testing.T, checks []findings.Check, id string) findings.Check {
	t.Helper()
	for _, c := range checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %s", id)
	return findings.Check{}
}

func assertUnproven(t *testing.T, c findings.Check) {
	t.Helper()
	if c.State != findings.Unknown || c.Completeness != findings.Partial || c.Reason != "snapshot_incomplete" {
		t.Fatalf("%s = %s/%s/%q, want UNKNOWN/partial/snapshot_incomplete", c.ID, c.State, c.Completeness, c.Reason)
	}
	if !c.ValidObservations() {
		t.Fatalf("%s observations are not valid: %+v", c.ID, c)
	}
}

func TestEmptySnapshotNeverPasses(t *testing.T) {
	for _, raw := range []string{`{}`, `null`} {
		a, err := ParseAWSSnapshot([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		checks, _ := EvaluateAWS("123456789012", []string{"aws-s3", "aws-vpc"}, a)
		for _, c := range checks {
			assertUnproven(t, c)
		}
		k, err := ParseK8sSnapshot([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		checks, _ = EvaluateK8s("c1", []string{"k8s-workloads", "k8s-rbac", "k8s-network"}, k)
		for _, c := range checks {
			assertUnproven(t, c)
		}
		h, err := ParseHostSnapshot([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		checks, finds := EvaluateHost("h1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, h)
		for _, c := range checks {
			assertUnproven(t, c)
		}
		if len(finds) != 0 {
			t.Fatalf("absent sections must not invent findings: %v", findingKeys(finds))
		}
	}
}

func TestPresentEmptySectionsPass(t *testing.T) {
	k, err := ParseK8sSnapshot([]byte(`{"metadata":{"powers_recorded":true},"workloads":[],"rbac_bindings":[],"network_policies":[],"namespaces":[],
		"service_accounts":[],"ingresses":[],"gateways":[],"http_routes":[],"services":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := EvaluateK8s("c1", []string{"k8s-workloads", "k8s-rbac", "k8s-network"}, k)
	for _, c := range checks {
		if c.State != findings.Pass || c.Completeness != findings.Complete {
			t.Fatalf("%s = %s/%s, want PASS/complete", c.ID, c.State, c.Completeness)
		}
	}
}

func TestIncompleteSectionNeverPasses(t *testing.T) {
	a, err := ParseAWSSnapshot([]byte(`{"metadata":{"incomplete":["s3_buckets"]},"s3_buckets":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := EvaluateAWS("123456789012", []string{"aws-s3"}, a)
	assertUnproven(t, checkByID(t, checks, "aws.s3"))

	// Findings from the part that was read are still reported.
	a, err = ParseAWSSnapshot([]byte(`{"security_groups":[{"id":"sg-1","ingress_world":true,"ports":[22]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, finds := EvaluateAWS("123456789012", []string{"aws-vpc"}, a)
	c := checkByID(t, checks, "aws.vpc")
	if c.State != findings.Fail || c.Completeness != findings.Partial || len(finds) != 1 {
		t.Fatalf("got %s/%s %v", c.State, c.Completeness, findingKeys(finds))
	}
}

func TestBroadBuiltInSubjectsAreNotIgnored(t *testing.T) {
	k, err := ParseK8sSnapshot([]byte(`{"rbac_bindings":[
		{"name":"crb/a","subject":"User:system:anonymous","system_subject":true,"cluster_admin":true},
		{"name":"crb/b","subject":"Group:system:unauthenticated","system_subject":true,"wildcard_rules":true},
		{"name":"crb/c","subject":"Group:system:authenticated","system_subject":true,"grants_secrets":true},
		{"name":"crb/d","subject":"Group:system:serviceaccounts","system_subject":true,"cluster_admin":true},
		{"name":"crb/e","subject":"Group:system:masters","system_subject":true,"cluster_admin":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateK8s("c1", []string{"k8s-rbac"}, k)
	keys := findingKeys(finds)
	for _, want := range []string{
		"k8s-cluster-admin-binding:crb/a:User:system:anonymous", "k8s-rbac-wildcard:crb/b:Group:system:unauthenticated",
		"k8s-rbac-secrets-access:crb/c:Group:system:authenticated", "k8s-cluster-admin-binding:crb/d:Group:system:serviceaccounts",
	} {
		if !slices.Contains(keys, want) {
			t.Fatalf("missing %s in %v", want, keys)
		}
	}
	if len(keys) != 4 {
		t.Fatalf("system:masters must stay ignored: %v", keys)
	}
}

func TestCheckTarget(t *testing.T) {
	for _, tc := range []struct {
		snap, target string
		targets      int
		want         string
	}{
		{"123456789012", "123456789012", 2, ""},
		{"", "c1", 1, ""},
		{"210987654321", "123456789012", 1, "snapshot_target_mismatch"},
		{"", "c1", 2, "snapshot_target_unknown"},
	} {
		if got := CheckTarget(tc.snap, tc.target, tc.targets); got != tc.want {
			t.Fatalf("CheckTarget(%q,%q,%d)=%q want %q", tc.snap, tc.target, tc.targets, got, tc.want)
		}
	}
}

func TestPolicyUsesRealIAMActionsAndStarOnlyWhereRequired(t *testing.T) {
	bad := []byte(`{"Version":"2012-10-17","Statement":[{"Sid":"R","Effect":"Allow","Action":["s3:GetBucketPolicyStatus"],"Resource":["*"]}]}`)
	if VerifyAWSLeastPrivilege(bad) == nil {
		t.Fatal(`a resource-scoped action must not be granted on "*"`)
	}
	raw, _, _ := PublishedPolicies()
	for _, want := range []string{`"s3:GetBucketPublicAccessBlock"`, `"iam:GetAccountAuthorizationDetails"`, `"ec2:DescribeRegions"`, `"*"`} {
		if !bytesContains(raw, want) {
			t.Fatalf("published policy lacks %s", want)
		}
	}
	if bytesContains(raw, `"s3:GetPublicAccessBlock"`) {
		t.Fatal("s3:GetPublicAccessBlock is the account-level action name's lookalike, not the bucket one")
	}
}

func bytesContains(b []byte, s string) bool { return strings.Contains(string(b), s) }

func TestAllPortsRuleIsOneFinding(t *testing.T) {
	a, err := ParseAWSSnapshot([]byte(`{"ec2_instances":[],"security_groups":[{"id":"sg-1","ingress_world":true,"all_ports":true,"ports":[]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateAWS("123456789012", []string{"aws-vpc"}, a)
	if keys := findingKeys(finds); len(keys) != 1 || keys[0] != "vpc-open-all-ports:sg-1" || finds[0].Severity != "critical" {
		t.Fatalf("got %v", keys)
	}
}

func TestRBACKeysDoNotDependOnSubjectOrder(t *testing.T) {
	keysBySubject := func(order ...string) map[string]string {
		var rows []string
		for _, s := range order {
			rows = append(rows, `{"name":"crb/x","subject":"`+s+`","cluster_admin":true}`)
		}
		k, err := ParseK8sSnapshot([]byte(`{"rbac_bindings":[` + strings.Join(rows, ",") + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, finds := EvaluateK8s("c1", []string{"k8s-rbac"}, k)
		out := map[string]string{}
		for _, f := range finds {
			for _, s := range order {
				if strings.Contains(f.Title, s+" bound") {
					out[s] = f.Fingerprint
				}
			}
		}
		return out
	}
	a := keysBySubject("User:alice", "User:bob")
	b := keysBySubject("User:bob", "User:alice")
	alone := keysBySubject("User:bob")
	if len(a) != 2 || a["User:alice"] != b["User:alice"] || a["User:bob"] != b["User:bob"] || a["User:bob"] != alone["User:bob"] {
		t.Fatalf("fingerprints moved between subjects: %v %v %v", a, b, alone)
	}
}

// A namespace's service accounts, or one in its user form, are not built-in
// component subjects, although their names start with "system:".
func TestServiceAccountSubjectsAreNotIgnored(t *testing.T) {
	for _, subject := range []string{"Group:system:serviceaccounts:default", "User:system:serviceaccount:default:app"} {
		k, err := ParseK8sSnapshot([]byte(`{"rbac_bindings":[{"name":"crb/x","subject":"` + subject + `","system_subject":true,"cluster_admin":true}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, finds := EvaluateK8s("c1", []string{"k8s-rbac"}, k); len(finds) != 1 {
			t.Errorf("%s: got %v", subject, findingKeys(finds))
		}
	}
}

func TestIAMWithoutEscalationAnalysisIsNotAPass(t *testing.T) {
	a, err := ParseAWSSnapshot([]byte(`{"root_mfa_enabled":true,"root_access_keys_active":false,"iam_users":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := EvaluateAWS("123456789012", []string{"aws-iam"}, a)
	if c := checkByID(t, checks, "aws.iam"); c.State != findings.Unknown {
		t.Fatalf("got %s/%s", c.State, c.Completeness)
	}
}
