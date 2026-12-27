package infra

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

// Complete, safe snapshots: every field of them is one whose absence must not pass.
const (
	safeAWS = `{"metadata":{"world_ports_complete":true},"root_mfa_enabled":true,"root_access_keys_active":false,
		"iam_users":[{"name":"u","wildcard_admin":false}],"iam_escalation_paths":[],"iam_admin_roles":[],
		"ec2_instances":[{"id":"i-1","imdsv1_enabled":false,"public_ip":false}],
		"s3_buckets":[{"name":"b","public_access_block":true,"public_policy":false}],
		"security_groups":[{"id":"sg-1","default_vpc":false,"ingress_world":false,"all_ports":false,"ports":[],"port_ranges":[]}],
		"cloud_trails":[{"name":"t","multi_region":true,"log_file_validation":true,"is_logging":true}]}`
	safeK8s = `{"metadata":{"powers_recorded":true},"workloads":[{"namespace":"a","name":"w","replicas":1,"privileged":false,"host_namespace":false,"run_as_non_root":true,
		"host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["s"]}],
		"rbac_bindings":[{"name":"n","subject":"User:a","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":[]}],
		"network_policies":[{"namespace":"a","policy_count":1,"default_deny_ingress":true,"default_deny_egress":true}],
		"namespaces":[{"name":"a","pod_security_enforce":"restricted"}],
		"service_accounts":[{"namespace":"a","name":"s","role_arn":"arn:aws:iam::123456789012:role/r"}],
		"services":[{"namespace":"a","name":"s","type":"ClusterIP","load_balancer_class":"","source_ranges":[],"annotations":{},"images":[],"ports":[]}],
		"ingresses":[{"namespace":"a","name":"i","class":"nginx","tls":true,"annotations":{},"backends":["s"]}],
		"gateways":[{"namespace":"a","name":"g","class":"c","annotations":{},"listeners":[{"name":"l","protocol":"HTTPS","port":443}]}],
		"http_routes":[{"namespace":"a","name":"h","parents":[{"name":"g"}],"https_redirect":false,"backends":[{"namespace":"a","name":"s"}]}]}`
	safeHost = `{"docker_daemon":{"unencrypted_tcp":false,"icc_enabled":false,"no_new_privileges":true},
		"containers":[{"name":"c","privileged":false,"docker_socket_mounted":false}],
		"sysctl":{"ip_forward":0,"kptr_restrict":2,"suid_dumpable":0},
		"ssh":{"permit_root_login":false,"password_authentication":false}}`
)

// dropField returns raw with one field of section (or of its first item, or of
// that item's first nested item) removed.
func dropField(t *testing.T, raw, section string, path ...string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	first := func(v any) map[string]any {
		if l, ok := v.([]any); ok {
			v = l[0]
		}
		return v.(map[string]any)
	}
	o := first(doc[section])
	for _, p := range path[:len(path)-1] {
		o = first(o[p])
	}
	delete(o, path[len(path)-1])
	out, _ := json.Marshal(doc)
	return out
}

type evalFn func(*testing.T, []byte) []findings.Check

func TestMissingFieldsNeverPass(t *testing.T) {
	aws := func(t *testing.T, raw []byte) []findings.Check {
		s, err := ParseAWSSnapshot(raw)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := EvaluateAWS("123456789012", []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}, s)
		return c
	}
	k8s := func(t *testing.T, raw []byte) []findings.Check {
		s, err := ParseK8sSnapshot(raw)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := EvaluateK8s("c1", []string{"k8s-workloads", "k8s-rbac", "k8s-network"}, s)
		return c
	}
	host := func(t *testing.T, raw []byte) []findings.Check {
		s, err := ParseHostSnapshot(raw)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := EvaluateHost("h1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, s)
		return c
	}
	for _, tc := range []struct {
		eval           evalFn
		raw, check     string
		section, field string
	}{
		{aws, safeAWS, "aws.iam", "iam_users", "name wildcard_admin"},
		{aws, safeAWS, "aws.vpc", "ec2_instances", "id imdsv1_enabled public_ip"},
		{aws, safeAWS, "aws.s3", "s3_buckets", "name public_access_block public_policy"},
		{aws, safeAWS, "aws.vpc", "security_groups", "id default_vpc ingress_world all_ports ports port_ranges"},
		{aws, safeAWS, "aws.cloudtrail", "cloud_trails", "name multi_region log_file_validation is_logging"},
		{k8s, safeK8s, "k8s.workloads", "workloads", "namespace name privileged host_namespace run_as_non_root host_path_mounts automount_sa_token writable_rootfs exposed_ai_port"},
		{k8s, safeK8s, "k8s.identity", "workloads", "service_account_names"},
		{k8s, safeK8s, "k8s.rbac", "rbac_bindings", "name subject system_subject cluster_admin wildcard_rules grants_secrets"},
		{k8s, safeK8s, "k8s.escalation", "rbac_bindings", "name subject system_subject powers"},
		{k8s, safeK8s, "k8s.network", "network_policies", "namespace policy_count default_deny_ingress default_deny_egress"},
		{k8s, safeK8s, "k8s.admission", "namespaces", "name pod_security_enforce"},
		{k8s, safeK8s, "k8s.identity", "service_accounts", "namespace name role_arn"},
		{k8s, safeK8s, "k8s.exposure", "services", "namespace name type load_balancer_class source_ranges annotations images ports"},
		{k8s, safeK8s, "k8s.exposure", "ingresses", "namespace name class tls annotations backends"},
		{k8s, safeK8s, "k8s.exposure", "gateways", "namespace name class annotations listeners listeners.name listeners.protocol listeners.port"},
		{k8s, safeK8s, "k8s.exposure", "http_routes", "namespace name parents parents.name https_redirect backends backends.namespace backends.name"},
		{host, safeHost, "host.docker", "docker_daemon", "unencrypted_tcp icc_enabled no_new_privileges"},
		{host, safeHost, "host.docker", "containers", "name privileged docker_socket_mounted"},
		{host, safeHost, "host.sysctl", "sysctl", "kptr_restrict suid_dumpable"},
		{host, safeHost, "host.ssh", "ssh", "permit_root_login password_authentication"},
	} {
		for _, field := range splitFields(tc.field) {
			c := checkByID(t, tc.eval(t, dropField(t, tc.raw, tc.section, field...)), tc.check)
			if c.State == findings.Pass || c.Completeness != findings.Partial {
				t.Errorf("%s without %s%v = %s/%s", tc.check, tc.section, field, c.State, c.Completeness)
			}
		}
	}
	// The complete snapshots still pass.
	for _, c := range append(append(aws(t, []byte(safeAWS)), k8s(t, []byte(safeK8s))...), host(t, []byte(safeHost))...) {
		if c.Completeness != findings.Complete || c.State == findings.Fail {
			t.Errorf("complete snapshot: %s = %s/%s", c.ID, c.State, c.Completeness)
		}
	}
	// The reported cases.
	for _, raw := range []string{`{"ssh":{}}`, `{"sysctl":{}}`, `{"sysctl":{"kptr_restrict":2}}`, `{"containers":[{}]}`, `{"ssh":{"permit_root_login":null,"password_authentication":false}}`} {
		for _, c := range host(t, []byte(raw)) {
			if c.State == findings.Pass {
				t.Errorf("%s: %s passed", raw, c.ID)
			}
		}
	}
}

func splitFields(s string) [][]string {
	var out [][]string
	for _, f := range strings.Fields(s) {
		out = append(out, strings.Split(f, "."))
	}
	return out
}
