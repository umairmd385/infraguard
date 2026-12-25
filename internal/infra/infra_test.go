package infra

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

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
		[]byte(`{"Version":"2012-10-17","Statement":[{"Sid":"R","Effect":"Allow","Action":["s3:GetBucketPolicyStatus"],"Resource":["*"]}]}`),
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
	if len(checks) != 7 {
		t.Fatalf("got %d checks, want 7", len(checks))
	}
	keys := findingKeys(finds)
	for _, want := range []string{
		"k8s-privileged-pod:prod/api",
		"k8s-host-namespace-shared:prod/api",
		"k8s-root-container:prod/api",
		"k8s-rbac-wildcard:dev-admin:Group:devs",
		"k8s-cluster-admin-binding:dev-admin:Group:devs",
		"k8s-rbac-secrets-access:dev-admin:Group:devs",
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

func TestShadowAIAndEscalationAndFreshness(t *testing.T) {
	awsRaw := []byte(`{
		"metadata": {"exported_at": "2026-12-20T07:00:00Z"},
		"root_mfa_enabled": true,
		"iam_escalation_paths": [{"principal": "ci-deploy", "action": "iam:PassRole"}],
		"ec2_instances": [{"id": "i-0abc", "imdsv1_enabled": true, "public_ip": true}],
		"security_groups": [{"id": "sg-ai", "ingress_world": true, "ports": [11434, 6333]}]
	}`)
	awsSnap, err := ParseAWSSnapshot(awsRaw)
	if err != nil {
		t.Fatal(err)
	}
	_, awsFinds := EvaluateAWS("123456789012", []string{"aws-iam", "aws-vpc"}, awsSnap)
	awsKeys := findingKeys(awsFinds)
	for _, want := range []string{
		"iam-escalation-path:ci-deploy:iam:PassRole",
		"aws-ec2-imdsv1-enabled:i-0abc",
		"vpc-open-ai-port:sg-ai:11434",
		"vpc-open-ai-port:sg-ai:6333",
	} {
		if !slices.Contains(awsKeys, want) {
			t.Fatalf("missing AWS escalation/AI key %q in %v", want, awsKeys)
		}
	}

	k8sRaw := []byte(`{
		"workloads": [{
			"namespace": "ml", "name": "vllm",
			"run_as_non_root": true,
			"host_path_mounts": true,
			"automount_sa_token": true,
			"writable_rootfs": true,
			"exposed_ai_port": true
		}]
	}`)
	k8sSnap, err := ParseK8sSnapshot(k8sRaw)
	if err != nil {
		t.Fatal(err)
	}
	_, k8sFinds := EvaluateK8s("eks-1", []string{"k8s-workloads"}, k8sSnap)
	k8sKeys := findingKeys(k8sFinds)
	for _, want := range []string{
		"k8s-hostpath-mount:ml/vllm",
		"k8s-sa-token-mounted:ml/vllm",
		"k8s-writable-rootfs:ml/vllm",
		"k8s-exposed-ai-service:ml/vllm",
	} {
		if !slices.Contains(k8sKeys, want) {
			t.Fatalf("missing K8s hardening/AI key %q in %v", want, k8sKeys)
		}
	}

	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	if err := CheckSnapshotFreshness(awsSnap.Metadata.ExportedAt, 2*time.Hour, now); err != nil {
		t.Fatalf("fresh snapshot failed check: %v", err)
	}
	if err := CheckSnapshotFreshness("2026-12-19T00:00:00Z", 2*time.Hour, now); !errors.Is(err, ErrSnapshotStale) {
		t.Fatalf("stale snapshot error=%v, want ErrSnapshotStale", err)
	}
	if err := CheckSnapshotFreshness("", 2*time.Hour, now); !errors.Is(err, ErrSnapshotStale) {
		t.Fatalf("missing exported_at error=%v, want ErrSnapshotStale", err)
	}
}

func TestEvaluateK8sSeverityOrderingAndMultiSubjectRBAC(t *testing.T) {
	raw := []byte(`{
		"workloads": [
			{"namespace": "app", "name": "low-first", "run_as_non_root": true, "writable_rootfs": true},
			{"namespace": "sys", "name": "crit-second", "run_as_non_root": true, "privileged": true}
		],
		"rbac_bindings": [
			{"name": "crb/shared-admin", "subject": "User:alice", "cluster_admin": true, "wildcard_rules": true, "grants_secrets": true},
			{"name": "crb/shared-admin", "subject": "User:bob", "cluster_admin": true, "wildcard_rules": true, "grants_secrets": true}
		]
	}`)
	snap, err := ParseK8sSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateK8s("stage-eks", []string{"k8s-workloads", "k8s-rbac"}, snap)
	var workloadSevs []string
	var rbacKeys []string
	for _, f := range finds {
		switch f.CheckID {
		case "k8s.workloads":
			workloadSevs = append(workloadSevs, f.Severity)
		case "k8s.rbac":
			rbacKeys = append(rbacKeys, f.Key)
		}
	}
	if len(workloadSevs) != 2 || workloadSevs[0] != "critical" || workloadSevs[1] != "low" {
		t.Fatalf("expected critical before low in k8s.workloads, got %v", workloadSevs)
	}
	if len(rbacKeys) != 6 {
		t.Fatalf("expected 6 distinct RBAC findings across 2 subjects, got %d (%v)", len(rbacKeys), rbacKeys)
	}
	seen := map[string]bool{}
	for _, k := range rbacKeys {
		if seen[k] {
			t.Fatalf("duplicate RBAC finding key %q in %v", k, rbacKeys)
		}
		seen[k] = true
	}
	// Verify replica-aggregated workload titles include pod count while keeping key stable.
	repSnap, err := ParseK8sSnapshot([]byte(`{
		"workloads": [{"namespace": "kube-system", "name": "daemonset/aws-node", "owner_kind": "DaemonSet", "owner_name": "aws-node", "replicas": 4, "privileged": true, "run_as_non_root": true}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	_, repFinds := EvaluateK8s("stage-eks", []string{"k8s-workloads"}, repSnap)
	if len(repFinds) != 1 || repFinds[0].Key != "k8s-privileged-pod:kube-system/daemonset/aws-node" || !strings.Contains(repFinds[0].Title, "x4 pods") {
		t.Fatalf("unexpected replica-aggregated finding: %+v", repFinds)
	}
}
