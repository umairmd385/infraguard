package infra

import (
	"errors"
	"slices"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestPublishedLeastPrivilegePolicies(t *testing.T) {
	awsJSON, k8sYAML, hostPaths := PublishedPolicies()
	if err := VerifyAWSLeastPrivilege(awsJSON); err != nil {
		t.Fatalf("shipped AWS policy failed least-privilege check: %v", err)
	}
	if err := VerifyK8sLeastPrivilege(k8sYAML); err != nil {
		t.Fatalf("shipped K8s ClusterRole failed least-privilege check: %v", err)
	}
	if err := VerifyHostReadOnlyProfile(hostPaths); err != nil {
		t.Fatalf("shipped host profile failed least-privilege check: %v", err)
	}
}

func TestLeastPrivilegeRejectsEscalation(t *testing.T) {
	badAWS := [][]byte{
		[]byte(`{"Version":"2012-10-17","Statement":[{"Sid":"W","Effect":"Allow","Action":["*"],"Resource":["arn:aws:iam::*:root"]}]}`),
		[]byte(`{"Version":"2012-10-17","Statement":[{"Sid":"W","Effect":"Allow","Action":["s3:PutBucketPolicy"],"Resource":["arn:aws:s3:::*"]}]}`),
		[]byte(`{"Version":"2012-10-17","Statement":[{"Sid":"S","Effect":"Allow","Action":["secretsmanager:GetSecretValue"],"Resource":["arn:aws:secretsmanager:*:*:secret:*"]}]}`),
		[]byte(`{"Version":"2012-10-17","Statement":[{"Sid":"R","Effect":"Allow","Action":["s3:ListAllMyBuckets"],"Resource":["*"]}]}`),
	}
	for i, raw := range badAWS {
		if err := VerifyAWSLeastPrivilege(raw); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("case %d: expected ErrPolicyViolation, got %v", i, err)
		}
	}

	badK8s := [][]byte{
		[]byte("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: bad\nrules:\n- apiGroups: [\"\"]\n  resources: [\"secrets\"]\n  verbs: [\"get\", \"list\"]\n"),
		[]byte("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: bad\nrules:\n- apiGroups: [\"\"]\n  resources: [\"pods\"]\n  verbs: [\"get\", \"delete\"]\n"),
		[]byte("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: bad\nrules:\n- apiGroups: [\"\"]\n  resources: [\"pods/exec\"]\n  verbs: [\"get\"]\n"),
		[]byte("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: bad\nrules:\n- apiGroups: [\"\"]\n  resources: [\"*\"]\n  verbs: [\"list\"]\n"),
	}
	for i, raw := range badK8s {
		if err := VerifyK8sLeastPrivilege(raw); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("k8s case %d: expected ErrPolicyViolation, got %v", i, err)
		}
	}

	if err := VerifyHostReadOnlyProfile([]string{"/etc/shadow"}); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for /etc/shadow, got %v", err)
	}
	if err := VerifyHostReadOnlyProfile(nil); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for empty host paths, got %v", err)
	}
}

func TestSnapshotParsingRejectsInvalidInputs(t *testing.T) {
	if _, err := ParseAWSSnapshot([]byte(`{"unknown":true}`)); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("expected ErrSnapshot for unknown AWS field, got %v", err)
	}
	if _, err := ParseK8sSnapshot([]byte(`{}{}`)); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("expected ErrSnapshot for trailing K8s JSON, got %v", err)
	}
	if _, err := ParseHostSnapshot([]byte(`not-json`)); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("expected ErrSnapshot for malformed host JSON, got %v", err)
	}
}

func TestEvaluateAWSPosture(t *testing.T) {
	raw := []byte(`{
		"root_mfa_enabled": false,
		"root_access_keys_active": true,
		"iam_users": [{"name": "ci-bot", "wildcard_admin": true}],
		"s3_buckets": [{"name": "corp-artifacts", "public_access_block": false, "public_policy": true}],
		"security_groups": [{"id": "sg-123", "default_vpc": true, "ingress_world": true, "ports": [22, 443]}],
		"cloud_trails": [{"name": "main", "multi_region": false, "log_file_validation": false, "is_logging": true}]
	}`)
	snap, err := ParseAWSSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	checks, finds := EvaluateAWS("123456789012", []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}, snap)
	if len(checks) != 4 {
		t.Fatalf("got %d checks, want 4", len(checks))
	}
	for _, c := range checks {
		if c.State != findings.Fail {
			t.Fatalf("check %s state = %s, want FAIL", c.ID, c.State)
		}
	}
	keys := findingKeys(finds)
	for _, want := range []string{
		"root-mfa-disabled",
		"root-access-keys-present",
		"iam-wildcard-admin:ci-bot",
		"s3-public-access-block-missing:corp-artifacts",
		"s3-public-policy:corp-artifacts",
		"vpc-open-admin-port:sg-123:22",
		"vpc-default-open:sg-123",
		"cloudtrail-validation-disabled:main",
		"cloudtrail-not-multiregion",
	} {
		if !slices.Contains(keys, want) {
			t.Fatalf("missing finding key %q in %v", want, keys)
		}
	}
	if slices.Contains(keys, "vpc-open-admin-port:sg-123:443") {
		t.Fatalf("443 should not trigger open admin port warning/fail: %v", keys)
	}
}

func TestEvaluateK8sPosture(t *testing.T) {
	raw := []byte(`{
		"workloads": [{"namespace": "prod", "name": "api", "privileged": true, "host_namespace": true, "run_as_non_root": false}],
		"rbac_bindings": [
			{"name": "sys-ignore", "subject": "system:masters", "system_subject": true, "cluster_admin": true},
			{"name": "dev-admin", "subject": "Group:devs", "cluster_admin": true, "wildcard_rules": true, "grants_secrets": true}
		],
		"network_policies": [{"namespace": "prod", "policy_count": 0}, {"namespace": "payments", "policy_count": 2}]
	}`)
	snap, err := ParseK8sSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	checks, finds := EvaluateK8s("prod-eks", []string{"k8s-workloads", "k8s-rbac", "k8s-network"}, snap)
	if len(checks) != 3 {
		t.Fatalf("got %d checks, want 3", len(checks))
	}
	keys := findingKeys(finds)
	for _, want := range []string{
		"k8s-privileged-pod:prod/api",
		"k8s-host-namespace-shared:prod/api",
		"k8s-root-container:prod/api",
		"k8s-rbac-wildcard:dev-admin",
		"k8s-cluster-admin-binding:dev-admin",
		"k8s-rbac-secrets-access:dev-admin",
		"k8s-default-allow-namespace:prod",
	} {
		if !slices.Contains(keys, want) {
			t.Fatalf("missing finding key %q in %v", want, keys)
		}
	}
	if slices.Contains(keys, "k8s-cluster-admin-binding:sys-ignore") || slices.Contains(keys, "k8s-default-allow-namespace:payments") {
		t.Fatalf("unexpected finding in %v", keys)
	}
}

func TestEvaluateHostPosture(t *testing.T) {
	raw := []byte(`{
		"docker_daemon": {"unencrypted_tcp": true, "icc_enabled": true, "no_new_privileges": false},
		"containers": [{"name": "runner", "privileged": false, "docker_socket_mounted": true}],
		"sysctl": {"kptr_restrict": 0, "suid_dumpable": 2},
		"ssh": {"permit_root_login": true, "password_authentication": true}
	}`)
	snap, err := ParseHostSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	checks, finds := EvaluateHost("prod-node-1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, snap)
	if len(checks) != 3 {
		t.Fatalf("got %d checks, want 3", len(checks))
	}
	keys := findingKeys(finds)
	for _, want := range []string{
		"docker-unencrypted-tcp",
		"docker-icc-enabled",
		"docker-no-new-privs-missing",
		"docker-socket-mounted:runner",
		"host-insecure-sysctl:kptr_restrict",
		"host-insecure-sysctl:suid_dumpable",
		"host-ssh-root-login",
		"host-ssh-password-auth",
	} {
		if !slices.Contains(keys, want) {
			t.Fatalf("missing finding key %q in %v", want, keys)
		}
	}
}

func findingKeys(list []findings.Finding) []string {
	out := make([]string, len(list))
	for i, f := range list {
		out[i] = f.Key
	}
	return out
}
