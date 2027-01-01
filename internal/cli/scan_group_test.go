package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

func TestPlatformIsDecidedByNamespaceNotName(t *testing.T) {
	for _, c := range []struct {
		key      string
		platform bool
	}{
		{"k8s-rbac-wildcard:crb/system:controller:x:ServiceAccount:kube-system/x", true},
		{"k8s-rbac-wildcard:crb/system:evil:ServiceAccount:shop/x", false},
		{"k8s-rbac-wildcard:crb/system:x:User:someone", false},
		{"k8s-cluster-admin-binding:crb/x:ServiceAccount:kube-system", false}, // cut off
		{"k8s-root-container:kube-system/daemonset/a", true},
		{"k8s-root-container:shop/kube-system", false},
		{"k8s-default-allow-namespace:kube-public", true},
		{"k8s-exposed-admin-ui:ingress:kube-system/r:shop/grafana", false},
		{"vpc-open-admin-port:sg-1:22", false},

		{"k8s-rbac-secrets-access:rb/kube-system/r:ServiceAccount:kube-node-lease/x#0123456789abcdef", true},
		// A user or group may be named like a ServiceAccount.
		{"k8s-rbac-wildcard:crb/x:User:a:ServiceAccount:kube-system/x", false},
		{"k8s-rbac-wildcard:crb/x:Group:a:ServiceAccount:kube-system/x", false},
		// Redaction can take the :User: or :Group: of such a name with it.
		{"k8s-rbac-wildcard:rb/shop/x-token:[REDACTED];:ServiceAccount:kube-system/y#aa1d000000000000", false},
		{"k8s-rbac-wildcard:rb/shop/x-auth:[REDACTED],:ServiceAccount:kube-system/y#aa1d000000000000", false},
		{"k8s-psa-missing:kube-system#0123456789abcdef", false},
		{"k8s-irsa-role:arn:aws:iam::123456789012:role/r:kube-system/deployment/a", true},
		// An object of the user's that exposes a system UI is theirs.
		{"k8s-exposed-admin-ui:ingress:shop/r:kube-system/grafana", false},
		{"k8s-exposed-admin-ui:httproute:shop/r:kube-system/grafana", false},
		{"k8s-exposed-admin-ui:ingress:kube-system/r:kube-system/grafana", true},
		{"k8s-admin-ui-unknown-scheme:ingress:shop/r:kube-system/grafana", false},
		{"k8s-admin-ui-unknown-scheme:ingress:kube-system/r:kube-system/grafana", true},
		// Cut after the route, whose namespace is not the service's.
		{"k8s-exposed-admin-ui:ingress:kube-system/r#0123456789abcdef", false},
		{"k8s-open-loadbalancer:kube-system/s", true},
		{"k8s-plain-http-gateway:kube-system/g:web", true},
		{"k8s-root-container:kube-system", false},
	} {
		got := groupFindings([]findings.Finding{{Key: c.key}})
		if len(got) != 1 || got[0].platform != c.platform {
			t.Errorf("%s: %+v, want platform %v", c.key, got, c.platform)
		}
	}
}

func TestGroupingKeepsEveryFinding(t *testing.T) {
	var list []findings.Finding
	add := func(key, fix string) {
		list = append(list, findings.Finding{Key: key, Severity: "medium", Remediation: findings.Remediation{General: fix}})
	}
	for i := range 500 {
		add(fmt.Sprintf("k8s-root-container:shop/d%03d", 499-i), "non-root")
		add(fmt.Sprintf("k8s-sa-token-mounted:shop/d%03d", i), "no token")
	}
	add("k8s-root-container:kube-system/a", "non-root")
	add("k8s-root-container:kube-system/b", "non-root")
	add("k8s-sa-token-mounted:kube-system/a", "no token")

	check := func(problems, objects int) []problem {
		t.Helper()
		got := groupFindings(list)
		if len(got) != problems {
			t.Fatalf("%d problems, want %d", len(got), problems)
		}
		total := 0
		for _, p := range got {
			total += len(p.objects)
			if !slices.IsSorted(p.objects) {
				t.Errorf("objects of %s are not sorted", p.rule)
			}
		}
		if total != objects {
			t.Fatalf("%d objects, want %d", total, objects)
		}
		return got
	}
	for i, p := range check(4, 1003) {
		if p.platform != (i >= 2) {
			t.Errorf("problem %d: platform = %v, want workloads first", i, p.platform)
		}
	}

	add("k8s-root-container:shop/other", "another fix")
	if got := check(5, 1004); got[2].fix != "another fix" || got[0].rule != "k8s-root-container" || got[1].rule != "k8s-sa-token-mounted" {
		t.Fatalf("order: %s, %s, %s %q", got[0].rule, got[1].rule, got[2].rule, got[2].fix)
	}
}

func TestGroupingOrderTitlesAndObjects(t *testing.T) {
	got := groupFindings([]findings.Finding{
		{Key: "root-mfa-disabled", Severity: "low"},
		{Key: "new-rule:b", Severity: "high", Title: "Its own title"},
		{Key: "k8s-rbac-wildcard:crb/system:a:ServiceAccount:shop/x", Severity: "critical"},
		{Key: "k8s-root-container:kube-system/a", Severity: "critical"},
	})
	var lines []string
	for _, p := range got {
		lines = append(lines, fmt.Sprintf("%v %s %s %q %q", p.platform, p.severity, p.rule, p.title, p.objects))
	}
	want := []string{
		`false critical k8s-rbac-wildcard "Binding grants wildcard rules" ["crb/system:a → ServiceAccount:shop/x"]`,
		`false high new-rule "Its own title" ["b"]`,
		`false low root-mfa-disabled "Root user has no MFA" []`,
		`true critical k8s-root-container "Workload may run as root" ["kube-system/a"]`,
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("got\n%s", strings.Join(lines, "\n"))
	}
}

// everyRuleFindings raises every rule this build has at least once.
func everyRuleFindings(t *testing.T) []findings.Finding {
	t.Helper()
	parse := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	aws, err := infra.ParseAWSSnapshot([]byte(`{
		"root_mfa_enabled": false, "root_access_keys_active": true,
		"iam_users": [{"name": "u", "wildcard_admin": true}],
		"iam_escalation_paths": [{"principal": "p", "action": "iam:PassRole"}],
		"iam_admin_roles": ["r"],
		"s3_account_public_access_block": false, "s3_buckets": [{"name": "b", "public_access_block": false, "public_policy": true, "encryption_configured": false, "versioning_enabled": false, "logging_enabled": false, "bucket_owner_enforced": false, "acl_public_grants": true}],
		"security_groups": [{"id": "sg-all", "ingress_world": true, "all_ports": true},
			{"id": "sg-1", "default_vpc": true, "ingress_world": true, "ports": [22, 6333, 6379, 1234]}],
		"ec2_instances": [{"id": "i-1", "imdsv1_enabled": true}],
		"cloud_trails": [{"name": "t", "multi_region": false, "log_file_validation": false, "is_logging": true}]
	}`))
	parse(err)
	k8s, err := infra.ParseK8sSnapshot([]byte(`{
		"metadata": {"powers_recorded": true},
		"workloads": [{"namespace": "a", "name": "w", "privileged": true, "host_namespace": true, "run_as_non_root": false,
			"host_path_mounts": true, "automount_sa_token": true, "writable_rootfs": true,
			"exposed_ai_port": true, "service_account_names": ["s"]}],
		"rbac_bindings": [{"name": "crb/b", "subject": "User:u", "cluster_admin": true,
			"wildcard_rules": true, "grants_secrets": true},
			{"name": "crb/p", "subject": "User:v", "powers": [{"power": "exec"}, {"power": "run-workloads"},
			{"power": "mint-tokens"}, {"power": "impersonate"}, {"power": "bind"}, {"power": "write-bindings"},
			{"power": "kubelet"}, {"power": "approve"}, {"power": "sign"}, {"power": "admission"}]},
			{"name": "rb/a/m", "subject": "User:w", "powers": [{"power": "mint-tokens"}]},
			{"name": "crb/s", "subject": "ServiceAccount:a/s", "powers": [{"power": "impersonate"}]}],
		"network_policies": [{"namespace": "a", "policy_count": 0},
			{"namespace": "b", "policy_count": 1, "default_deny_ingress": false, "default_deny_egress": false}],
		"namespaces": [{"name": "a"}, {"name": "p", "pod_security_enforce": "privileged"}],
		"service_accounts": [{"namespace": "a", "name": "s", "role_arn": "arn:aws:iam::123456789012:role/r"}],
		"ingresses": [{"namespace": "a", "name": "i", "backends": ["grafana"]},
			{"namespace": "a", "name": "alb", "class": "alb", "tls": true, "backends": ["kibana"]}],
		"gateways": [{"namespace": "a", "name": "g", "listeners": [{"name": "web", "protocol": "HTTP", "port": 80}]}],
		"http_routes": [],
		"services": [{"namespace": "a", "name": "lb", "type": "LoadBalancer"}, {"namespace": "a", "name": "redis"}]
	}`))
	parse(err)
	host, err := infra.ParseHostSnapshot([]byte(`{
		"docker_daemon": {"unencrypted_tcp": true, "icc_enabled": true, "no_new_privileges": false},
		"containers": [{"name": "c", "docker_socket_mounted": true}],
		"sysctl": {"kptr_restrict": 0, "suid_dumpable": 2},
		"ssh": {"permit_root_login": true, "password_authentication": true}
	}`))
	parse(err)

	_, list := infra.EvaluateAWS("123456789012", []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}, aws)
	_, more := infra.EvaluateK8s("c1", []string{"k8s-workloads", "k8s-rbac", "k8s-network"}, k8s)
	list = append(list, more...)
	_, more = infra.EvaluateHost("h1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, host)
	list = append(list, more...)
	return list
}

func TestEveryRuleHasATitle(t *testing.T) {
	list := everyRuleFindings(t)
	want := []string{
		"root-mfa-disabled", "root-access-keys-present", "iam-wildcard-admin", "iam-escalation-path",
		"iam-admin-role", "s3-public-access-block-missing", "s3-public-policy",
		"s3-account-public-block-incomplete", "s3-encryption-config-missing", "s3-versioning-disabled",
		"s3-logging-disabled", "s3-owner-enforcement-disabled", "s3-public-acl-grant", "vpc-open-all-ports",
		"vpc-open-admin-port", "vpc-open-ai-port", "vpc-open-data-port", "vpc-open-port", "vpc-default-open",
		"aws-ec2-imdsv1-enabled", "cloudtrail-validation-disabled", "cloudtrail-not-multiregion",

		"k8s-privileged-pod", "k8s-host-namespace-shared", "k8s-root-container", "k8s-hostpath-mount",
		"k8s-sa-token-mounted", "k8s-writable-rootfs", "k8s-exposed-ai-service", "k8s-rbac-wildcard",
		"k8s-cluster-admin-binding", "k8s-rbac-secrets-access", "k8s-default-allow-namespace",
		"k8s-namespace-ingress-open", "k8s-namespace-egress-open", "k8s-netpol-enforcement-unverified", "k8s-internal-admin",
		"k8s-psa-missing", "k8s-psa-privileged", "k8s-irsa-role", "k8s-exposed-admin-ui",
		"k8s-admin-ui-unknown-scheme", "k8s-plain-http-ingress", "k8s-plain-http-gateway", "k8s-open-loadbalancer",
		"k8s-power-exec", "k8s-power-run-workloads", "k8s-power-mint-tokens", "k8s-power-impersonate",
		"k8s-power-grant", "k8s-power-kubelet", "k8s-power-approve-certs", "k8s-power-admission",
		"k8s-escalation-path",

		"docker-unencrypted-tcp", "docker-icc-enabled", "docker-no-new-privs-missing", "docker-socket-mounted",
		"host-insecure-sysctl", "host-ssh-root-login", "host-ssh-password-auth",
	}
	slices.Sort(want)
	found := map[string]bool{}
	for _, f := range list {
		rule, _, _ := strings.Cut(f.Key, ":")
		found[rule] = true
	}
	if got := slices.Sorted(maps.Keys(found)); !slices.Equal(got, want) {
		t.Fatalf("the fixtures raise %v, want %v", got, want)
	}
	if got := slices.Sorted(maps.Keys(ruleTitles)); !slices.Equal(got, want) {
		t.Fatalf("titles are for %v, want %v", got, want)
	}
}
