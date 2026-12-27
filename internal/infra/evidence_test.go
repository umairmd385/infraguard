package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// checkEvidence resolves every pointer in raw and compares the copied values.
// "input", "pointer" and "count" are not fields of the item: a count is of the
// list it points to, or, on another item, of more than the finding could show.
func checkEvidence(t *testing.T, raw []byte, list []findings.Finding) {
	t.Helper()
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	var doc any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		if len(f.Evidence) < 1 || len(f.Evidence) > 8 {
			t.Errorf("%s: %d evidence items", f.Key, len(f.Evidence))
		}
		for _, e := range f.Evidence {
			if e.Type != "snapshot_item" || e.Data["input"] != digest {
				t.Errorf("%s: type %q input %q", f.Key, e.Type, e.Data["input"])
			}
			at, ok := resolve(doc, e.Data["pointer"])
			if !ok {
				t.Errorf("%s: pointer %q does not resolve", f.Key, e.Data["pointer"])
				continue
			}
			for k, got := range e.Data {
				var v any
				found := true
				switch {
				case k == "input" || k == "pointer":
					continue
				case k == "count":
					if a, isList := at.([]any); isList {
						v = json.Number(strconv.Itoa(len(a)))
						break
					}
					if n, err := strconv.Atoi(got); err != nil || n < 8 || len(f.Evidence) != 8 {
						t.Errorf("%s: count %q with %d items", f.Key, got, len(f.Evidence))
					}
					continue
				case k == "annotation.nginx" || k == "annotation.alb":
					obj, _ := at.(map[string]any)
					obj, _ = obj["annotations"].(map[string]any)
					v = strconv.FormatBool(hasAnnotationKey(obj, strings.TrimPrefix(k, "annotation.")+".ingress.kubernetes.io/"))
				case k == "value":
					v = at
				default:
					obj, _ := at.(map[string]any)
					if name, isAnnotation := strings.CutPrefix(k, "annotation."); isAnnotation {
						obj, _ = obj["annotations"].(map[string]any)
						v, found = obj[name]
					} else {
						v, found = obj[k]
					}
				}
				if want := evidenceValue(v); !found || got != want {
					t.Errorf("%s: %s %s = %q, snapshot has %q (present %v)", f.Key, e.Data["pointer"], k, got, want, found)
				}
			}
		}
	}
}

func resolve(doc any, pointer string) (any, bool) {
	rest, ok := strings.CutPrefix(pointer, "/")
	if !ok {
		return nil, false
	}
	for _, token := range strings.Split(rest, "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch v := doc.(type) {
		case map[string]any:
			if doc, ok = v[token]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(token)
			if err != nil || i < 0 || i >= len(v) {
				return nil, false
			}
			doc = v[i]
		default:
			return nil, false
		}
	}
	return doc, true
}

func hasAnnotationKey(annotations map[string]any, prefix string) bool {
	for k := range annotations {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// evidenceValue formats a snapshot value as evidence copies it. A port range is
// protocol:from-to, a power name[:limited], a listener protocol:port:name, and a
// parent or backend [namespace/]name[#section][@port].
func evidenceValue(v any) string {
	switch v := v.(type) {
	case []any:
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = evidenceValue(x)
		}
		return strings.Join(parts, ",")
	case map[string]any:
		switch {
		case v["power"] != nil:
			if v["limited"] == true {
				return fmt.Sprint(v["power"], ":limited")
			}
			return fmt.Sprint(v["power"])
		case v["from"] != nil:
			return fmt.Sprintf("%v:%v-%v", v["protocol"], v["from"], v["to"])
		case v["protocol"] != nil:
			return fmt.Sprintf("%v:%v:%v", v["protocol"], v["port"], v["name"])
		}
		out := fmt.Sprint(v["name"])
		if v["namespace"] != nil {
			out = fmt.Sprint(v["namespace"], "/", out)
		}
		if v["section_name"] != nil {
			out += fmt.Sprint("#", v["section_name"])
		}
		if v["port"] != nil {
			out += fmt.Sprint("@", v["port"])
		}
		return out
	default:
		return fmt.Sprint(v)
	}
}

// wantPrefixes fails unless the keys' prefixes (before the first ':') are exactly these.
func wantPrefixes(t *testing.T, list []findings.Finding, want ...string) {
	t.Helper()
	var got []string
	for _, f := range list {
		prefix, _, _ := strings.Cut(f.Key, ":")
		got = append(got, prefix)
	}
	slices.Sort(got)
	got = slices.Compact(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("finding prefixes = %v, want %v", got, want)
	}
}

// Every aws rule fires. sg-all and sg-range give many findings from one group.
const fullAWSSnapshot = `{
	"root_mfa_enabled": false,
	"root_access_keys_active": true,
	"iam_users": [{"name": "dev", "wildcard_admin": false}, {"name": "ci-bot", "wildcard_admin": true}],
	"iam_escalation_paths": [{"principal": "ci-deploy", "action": "iam:PassRole"}],
	"iam_admin_roles": ["AWSReservedSSO_Admin_abc", "deployer"],
	"s3_buckets": [{"name": "corp-artifacts", "public_access_block": false, "public_policy": true}],
	"security_groups": [
		{"id": "sg-closed", "default_vpc": false, "ingress_world": false, "all_ports": false, "ports": [], "port_ranges": []},
		{"id": "sg-all", "default_vpc": true, "ingress_world": true, "all_ports": true, "ports": [], "port_ranges": [],
		 "interfaces": 0},
		{"id": "sg-range", "default_vpc": false, "ingress_world": true, "all_ports": false, "ports": [22, 8000],
		 "port_ranges": [{"protocol": "tcp", "from": 0, "to": 65535}, {"protocol": "udp", "from": 3389, "to": 3389}],
		 "interfaces": 2, "public_interfaces": 1}
	],
	"ec2_instances": [
		{"id": "i-private", "imdsv1_enabled": true, "public_ip": false},
		{"id": "i-public", "imdsv1_enabled": true, "public_ip": true}
	],
	"cloud_trails": [
		{"name": "t1", "multi_region": false, "log_file_validation": false, "is_logging": true},
		{"name": "t2", "multi_region": true, "log_file_validation": true, "is_logging": false},
		{"name": "t3", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t4", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t5", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t6", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t7", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t8", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t9", "multi_region": false, "log_file_validation": true, "is_logging": true}
	]
}`

var awsModules = []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}

func TestAWSFindingsCarryEvidence(t *testing.T) {
	raw := []byte(fullAWSSnapshot)
	snap, err := ParseAWSSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateAWS("123456789012", awsModules, snap)
	wantPrefixes(t, finds, "root-mfa-disabled", "root-access-keys-present", "iam-wildcard-admin",
		"iam-escalation-path", "iam-admin-role", "s3-public-access-block-missing", "s3-public-policy",
		"vpc-open-all-ports", "vpc-open-admin-port", "vpc-open-ai-port", "vpc-open-data-port",
		"vpc-open-port", "vpc-default-open", "aws-ec2-imdsv1-enabled",
		"cloudtrail-validation-disabled", "cloudtrail-not-multiregion")
	checkEvidence(t, raw, finds)

	for _, f := range finds {
		for _, e := range f.Evidence {
			if !e.ObservedAt.IsZero() {
				t.Fatalf("%s: observed at %v without exported_at", f.Key, e.ObservedAt)
			}
		}
		// What the rule read is copied even when it is false.
		if f.Key == "aws-ec2-imdsv1-enabled:i-private" && f.Evidence[0].Data["public_ip"] != "false" {
			t.Fatalf("%s: %v", f.Key, f.Evidence[0].Data)
		}
		if f.Key == "cloudtrail-not-multiregion" {
			if len(f.Evidence) != 8 || f.Evidence[0].Data["pointer"] != "/cloud_trails" || f.Evidence[0].Data["count"] != "9" {
				t.Fatalf("%s: %d items, first %v", f.Key, len(f.Evidence), f.Evidence[0].Data)
			}
		}
	}

	dated := []byte(`{"metadata":{"exported_at":"2026-12-24T09:00:00Z"},` + fullAWSSnapshot[1:])
	snap, err = ParseAWSSnapshot(dated)
	if err != nil {
		t.Fatal(err)
	}
	_, finds = EvaluateAWS("123456789012", awsModules, snap)
	checkEvidence(t, dated, finds)
	want := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	for _, f := range finds {
		for _, e := range f.Evidence {
			if !e.ObservedAt.Equal(want) {
				t.Fatalf("%s: observed at %v", f.Key, e.ObservedAt)
			}
		}
	}
}

func TestHostFindingsCarryEvidence(t *testing.T) {
	raw := []byte(`{
		"docker_daemon": {"unencrypted_tcp": true, "icc_enabled": true, "no_new_privileges": false},
		"containers": [
			{"name": "ok", "privileged": false, "docker_socket_mounted": false},
			{"name": "runner", "privileged": false, "docker_socket_mounted": true}
		],
		"sysctl": {"ip_forward": 1, "kptr_restrict": 0, "suid_dumpable": 2},
		"ssh": {"permit_root_login": true, "password_authentication": true}
	}`)
	snap, err := ParseHostSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateHost("prod-node-1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, snap)
	wantPrefixes(t, finds, "docker-unencrypted-tcp", "docker-icc-enabled", "docker-no-new-privs-missing",
		"docker-socket-mounted", "host-insecure-sysctl", "host-ssh-root-login", "host-ssh-password-auth")
	checkEvidence(t, raw, finds)
}

func TestSourceItemRefusedIsNil(t *testing.T) {
	if got := (source{}).item("", nil); got != nil {
		t.Fatalf("%v", got)
	}
}

// A key the snapshot does not have is not copied, although the rule read its
// zero value.
func TestEvidenceOmitsAbsentFields(t *testing.T) {
	raw := []byte(`{
		"s3_buckets": [{"name": "b"}, {"public_policy": true}],
		"security_groups": [
			{"ingress_world": true, "ports": [22]},
			{"id": "sg-2", "ingress_world": true, "port_ranges": null, "all_ports": true, "interfaces": 1, "public_interfaces": 0}
		],
		"ec2_instances": [{"imdsv1_enabled": true}],
		"cloud_trails": [{"name": "t"}, {}]
	}`)
	snap, err := ParseAWSSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateAWS("123456789012", awsModules, snap)
	wantPrefixes(t, finds, "s3-public-access-block-missing", "s3-public-policy", "vpc-open-admin-port",
		"vpc-open-all-ports", "aws-ec2-imdsv1-enabled", "cloudtrail-validation-disabled", "cloudtrail-not-multiregion")
	checkEvidence(t, raw, finds)
	for _, f := range finds {
		if f.Key == "vpc-open-all-ports:sg-2" && f.Evidence[0].Data["public_interfaces"] != "0" {
			t.Fatalf("%s: %v", f.Key, f.Evidence[0].Data)
		}
	}

	raw = []byte(`{
		"docker_daemon": {"unencrypted_tcp": true},
		"containers": [{"name": "a", "privileged": true}, {"docker_socket_mounted": true}],
		"sysctl": {"kptr_restrict": 0},
		"ssh": {"permit_root_login": true}
	}`)
	host, err := ParseHostSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds = EvaluateHost("h1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, host)
	wantPrefixes(t, finds, "docker-unencrypted-tcp", "docker-no-new-privs-missing", "docker-socket-mounted",
		"host-insecure-sysctl", "host-ssh-root-login")
	checkEvidence(t, raw, finds)
}

// Every Kubernetes rule fires. The gateway has 10 routes without a redirect and
// one with.
func fullK8sSnapshot() string {
	routes := []string{`{"namespace":"edge","name":"safe","https_redirect":true,"parents":[{"name":"gw"}],"backends":[]}`}
	for i := range 10 {
		routes = append(routes, fmt.Sprintf(`{"namespace":"web","name":"r%d","https_redirect":false,
			"parents":[{"namespace":"edge","name":"gw","section_name":"http","port":80}],
			"backends":[{"namespace":"web","name":"app"},{"namespace":"web","name":"grafana"}]}`, i))
	}
	return `{
	"metadata": {"exported_at": "2026-12-24T09:00:00Z", "powers_recorded": true},
	"workloads": [
		{"namespace":"web","name":"ok","replicas":1,"privileged":false,"host_namespace":false,"run_as_non_root":true,
		 "host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":[]},
		{"namespace":"web","name":"bad","replicas":3,"privileged":true,"host_namespace":true,"run_as_non_root":false,
		 "host_path_mounts":true,"automount_sa_token":true,"writable_rootfs":true,"exposed_ai_port":true,
		 "service_account_names":["plain","s3","s3-old"]},
		{"namespace":"ci","name":"runner","replicas":1,"privileged":false,"host_namespace":false,"run_as_non_root":true,
		 "host_path_mounts":false,"automount_sa_token":true,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["runner"]}
	],
	"namespaces": [{"name":"good","pod_security_enforce":"baseline"},{"name":"web","pod_security_enforce":""},
		{"name":"legacy","pod_security_enforce":"privileged"}],
	"service_accounts": [
		{"namespace":"ci","name":"s3","role_arn":"arn:aws:iam::123456789012:role/other"},
		{"namespace":"web","name":"s3","role_arn":"arn:aws:iam::123456789012:role/app"},
		{"namespace":"web","name":"s3-old","role_arn":"arn:aws:iam::123456789012:role/app"}
	],
	"rbac_bindings": [
		{"name":"crb/system","subject":"Group:system:masters","system_subject":true,"cluster_admin":true,"wildcard_rules":true,"grants_secrets":true,"powers":[]},
		{"name":"crb/wide","subject":"User:other","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":true,"powers":[]},
		{"name":"crb/wide","subject":"Group:admins","system_subject":false,"cluster_admin":true,"wildcard_rules":true,"grants_secrets":true,"powers":[{"power":"exec","limited":false}]},
		{"name":"rb/ci/e","subject":"User:dev","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"exec","limited":false},{"power":"mint-tokens","limited":true}]},
		{"name":"rb/ops/w","subject":"ServiceAccount:ci/runner","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"write-bindings","limited":false}]},
		{"name":"rb/ops/b","subject":"Group:system:serviceaccounts:ci","system_subject":true,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"bind","limited":false}]},
		{"name":"crb/i","subject":"ServiceAccount:ops/admin","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"impersonate","limited":false}]},
		{"name":"crb/a","subject":"User:signer","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"approve","limited":false}]},
		{"name":"crb/s","subject":"User:signer","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"sign","limited":true}]},
		{"name":"rb/web/k","subject":"User:ops","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,
		 "powers":[{"power":"kubelet","limited":false},{"power":"run-workloads","limited":true},{"power":"admission","limited":false}]}
	],
	"network_policies": [{"namespace":"good","policy_count":2,"default_deny_ingress":false,"default_deny_egress":false},
		{"namespace":"web","policy_count":0,"default_deny_ingress":false,"default_deny_egress":false}],
	"services": [
		{"namespace":"web","name":"app","type":"ClusterIP","load_balancer_class":"","source_ranges":[],"annotations":{},"images":["example/app:1"]},
		{"namespace":"web","name":"console","type":"ClusterIP","load_balancer_class":"","source_ranges":[],"annotations":{},"images":["example/sidecar:1","dpage/pgadmin4:8"]},
		{"namespace":"web","name":"db","type":"LoadBalancer","load_balancer_class":"","source_ranges":["10.0.0.0/8","0.0.0.0/0"],
		 "annotations":{"service.beta.kubernetes.io/aws-load-balancer-type":"external","service.beta.kubernetes.io/aws-load-balancer-scheme":"internet-facing"},
		 "images":["adminer:4"]}
	],
	"ingresses": [
		{"namespace":"web","name":"nginx","class":"nginx","tls":true,"annotations":{"nginx.ingress.kubernetes.io/ssl-redirect":"false"},"backends":["app","console"]},
		{"namespace":"web","name":"member","class":"alb","tls":true,"annotations":{"alb.ingress.kubernetes.io/group.name":"g"},"backends":["grafana"]},
		{"namespace":"edge","name":"leader","class":"alb","tls":true,"annotations":{"alb.ingress.kubernetes.io/group.name":"g","alb.ingress.kubernetes.io/scheme":"internet-facing"},"backends":[]},
		{"namespace":"web","name":"unsaid","class":"alb","tls":true,"annotations":{},"backends":["console"]}
	],
	"gateways": [
		{"namespace":"edge","name":"inside","class":"gke-l7-rilb","annotations":{},"listeners":[{"name":"https","protocol":"HTTPS","port":443}]},
		{"namespace":"edge","name":"gw","class":"istio","annotations":{},"listeners":[{"name":"https","protocol":"HTTPS","port":443},{"name":"http","protocol":"HTTP","port":80}]}
	],
	"http_routes": [` + strings.Join(routes, ",") + `]
}`
}

var k8sModules = []string{"k8s-workloads", "k8s-rbac", "k8s-network"}

// k8sEvidence evaluates raw, checks all evidence, and returns the pointers of
// each finding by key.
func k8sEvidence(t *testing.T, raw string) ([]findings.Finding, map[string][]string) {
	t.Helper()
	snap, err := ParseK8sSnapshot([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateK8s("prod", k8sModules, snap)
	checkEvidence(t, []byte(raw), finds)
	pointers := map[string][]string{}
	for _, f := range finds {
		for _, e := range f.Evidence {
			pointers[f.Key] = append(pointers[f.Key], e.Data["pointer"])
		}
	}
	return finds, pointers
}

func wantPointers(t *testing.T, got map[string][]string, key string, want ...string) {
	t.Helper()
	if !slices.Equal(got[key], want) {
		t.Errorf("%s: pointers %v, want %v", key, got[key], want)
	}
}

func dataOf(list []findings.Finding, key string, i int) map[string]string {
	for _, f := range list {
		if f.Key == key && i < len(f.Evidence) {
			return f.Evidence[i].Data
		}
	}
	return nil
}

func TestK8sFindingsCarryEvidence(t *testing.T) {
	finds, got := k8sEvidence(t, fullK8sSnapshot())
	wantPrefixes(t, finds, "k8s-privileged-pod", "k8s-host-namespace-shared", "k8s-root-container", "k8s-hostpath-mount",
		"k8s-sa-token-mounted", "k8s-writable-rootfs", "k8s-exposed-ai-service", "k8s-psa-missing",
		"k8s-psa-privileged", "k8s-irsa-role", "k8s-rbac-wildcard", "k8s-cluster-admin-binding",
		"k8s-rbac-secrets-access", "k8s-default-allow-namespace", "k8s-exposed-admin-ui", "k8s-internal-admin",
		"k8s-namespace-ingress-open", "k8s-namespace-egress-open", "k8s-netpol-enforcement-unverified",
		"k8s-admin-ui-unknown-scheme", "k8s-plain-http-ingress", "k8s-plain-http-gateway", "k8s-open-loadbalancer",
		"k8s-escalation-path", "k8s-power-exec", "k8s-power-mint-tokens", "k8s-power-grant", "k8s-power-impersonate",
		"k8s-power-approve-certs", "k8s-power-kubelet", "k8s-power-run-workloads", "k8s-power-admission")

	wantPointers(t, got, "k8s-privileged-pod:web/bad", "/workloads/1")
	wantPointers(t, got, "k8s-psa-missing:web", "/namespaces/1")
	wantPointers(t, got, "k8s-irsa-role:arn:aws:iam::123456789012:role/app:web/bad",
		"/workloads/1", "/service_accounts/1", "/service_accounts/2")
	wantPointers(t, got, "k8s-cluster-admin-binding:crb/wide:Group:admins", "/rbac_bindings/2")
	wantPointers(t, got, "k8s-default-allow-namespace:web", "/network_policies/1")
	wantPointers(t, got, "k8s-internal-admin:web/console", "/services/1")
	wantPointers(t, got, "k8s-namespace-ingress-open:good", "/network_policies/0")
	wantPointers(t, got, "k8s-namespace-egress-open:good", "/network_policies/0")
	wantPointers(t, got, "k8s-netpol-enforcement-unverified", "/network_policies/0")

	// Matched by image, by name, and through the group member that says the scheme.
	wantPointers(t, got, "k8s-exposed-admin-ui:ingress:web/nginx:web/console", "/ingresses/0", "/services/1")
	wantPointers(t, got, "k8s-exposed-admin-ui:ingress:web/member:web/grafana", "/ingresses/1", "/ingresses/2")
	wantPointers(t, got, "k8s-admin-ui-unknown-scheme:ingress:web/unsaid:web/console", "/ingresses/3", "/services/1")
	wantPointers(t, got, "k8s-exposed-admin-ui:httproute:web/r0:web/grafana", "/http_routes/1", "/gateways/1")
	const db = "k8s-exposed-admin-ui:service:web/db:web/db"
	wantPointers(t, got, db, "/services/2")
	if d := dataOf(finds, db, 0); d["images"] != "adminer:4" || d["source_ranges"] != "10.0.0.0/8,0.0.0.0/0" {
		t.Errorf("%s: %v", db, d)
	}

	const gateway = "k8s-plain-http-gateway:edge/gw:http"
	wantPointers(t, got, gateway, "/gateways/1", "/http_routes/1", "/http_routes/2", "/http_routes/3", "/http_routes/4",
		"/http_routes/5", "/http_routes/6", "/http_routes/7")
	if d := dataOf(finds, gateway, 0); d["count"] != "10" || d["listeners"] != "HTTPS:443:https,HTTP:80:http" {
		t.Errorf("%s: %v", gateway, d)
	}

	// Two permissions of one subject, and one inherited from a group.
	wantPointers(t, got, "k8s-power-approve-certs:crb/a:User:signer", "/rbac_bindings/7", "/rbac_bindings/8")
	wantPointers(t, got, "k8s-power-approve-certs:crb/s:User:signer", "/rbac_bindings/8", "/rbac_bindings/7")
	wantPointers(t, got, "k8s-power-grant:rb/ops/w:ServiceAccount:ci/runner", "/rbac_bindings/4", "/rbac_bindings/5")
	wantPointers(t, got, "k8s-power-exec:rb/ci/e:User:dev", "/rbac_bindings/3")
	if d := dataOf(finds, "k8s-power-exec:rb/ci/e:User:dev", 0); d["powers"] != "exec,mint-tokens:limited" {
		t.Errorf("powers: %v", d)
	}

	// The step, the pod it runs in, the two halves of the next, and the goal.
	wantPointers(t, got, "k8s-escalation-path:User:dev", "/rbac_bindings/3", "/workloads/2",
		"/rbac_bindings/4", "/rbac_bindings/5", "/rbac_bindings/6")
}

func binding(name, subject, extra string) string {
	return fmt.Sprintf(`{"name":%q,"subject":%q,%s}`, name, subject, extra)
}

func bindings(list ...string) string {
	return `{"metadata":{"powers_recorded":true},"workloads":[],"rbac_bindings":[` + strings.Join(list, ",") + `]}`
}

func power(names ...string) string {
	var list []string
	for _, name := range names {
		name, limited := strings.CutSuffix(name, "?")
		list = append(list, fmt.Sprintf(`{"power":%q,"limited":%t}`, name, limited))
	}
	return `"powers":[` + strings.Join(list, ",") + `]`
}

func TestEscalationEvidenceIsWhatTheDecisionRestedOn(t *testing.T) {
	const all, dev = "Group:system:serviceaccounts", "k8s-escalation-path:User:dev"
	// One name, several entries of the subject: the unlimited one granted it.
	_, got := k8sEvidence(t, bindings(binding("crb/x", "User:b", power("exec")), binding("crb/x", "User:a", power("exec?")),
		binding("crb/x", "User:a", power("exec"))))
	wantPointers(t, got, "k8s-power-exec:crb/x:User:a", "/rbac_bindings/2")

	// The last account controls the cluster by cluster-admin, or by wildcard rules.
	for _, field := range []string{"cluster_admin", "wildcard_rules"} {
		finds, got := k8sEvidence(t, bindings(binding("rb/ops/m", "User:dev", power("mint-tokens")),
			binding("crb/g", "ServiceAccount:ops/a", `"`+field+`":true,`+power("run-workloads"))))
		wantPointers(t, got, dev, "/rbac_bindings/0", "/rbac_bindings/1")
		if d := dataOf(finds, dev, 1); d[field] != "true" {
			t.Errorf("%s: %v", field, d)
		}
	}

	// It holds one half itself, cluster-wide, and all accounts the other: in one
	// namespace, then cluster-wide.
	_, got = k8sEvidence(t, bindings(binding("rb/ci/m", "User:dev", power("mint-tokens")),
		binding("crb/w1", "ServiceAccount:other/w", power("write-bindings")),
		binding("crb/w2", "ServiceAccount:ci/w", power("write-bindings")),
		binding("rb/ops/b", all, power("bind")), binding("crb/i", "ServiceAccount:ops/a", power("impersonate"))))
	wantPointers(t, got, dev, "/rbac_bindings/0", "/rbac_bindings/2", "/rbac_bindings/3", "/rbac_bindings/4")
	wantPointers(t, got, "k8s-escalation-path:ServiceAccount:other/w", "/rbac_bindings/1", "/rbac_bindings/3", "/rbac_bindings/4")
	_, got = k8sEvidence(t, bindings(binding("rb/ci/m", "User:dev", power("mint-tokens")),
		binding("crb/w", "ServiceAccount:ci/w", power("write-bindings")), binding("crb/b", all, power("bind"))))
	wantPointers(t, got, dev, "/rbac_bindings/0", "/rbac_bindings/1", "/rbac_bindings/2")

	// An account only a workload names.
	_, got = k8sEvidence(t, `{"metadata":{"powers_recorded":true},"workloads":[{"namespace":"ci","name":"w",
		"service_account_names":["quiet"]}],"rbac_bindings":[`+binding("rb/ci/r", "User:dev", power("run-workloads"))+","+
		binding("crb/i", "User:system:serviceaccount:ci:quiet", power("impersonate"))+`]}`)
	wantPointers(t, got, dev, "/rbac_bindings/0", "/rbac_bindings/1")
	_, got = k8sEvidence(t, `{"metadata":{"powers_recorded":true},"workloads":[{"namespace":"ci","name":"w",
		"service_account_names":["quiet"]}],"rbac_bindings":[`+binding("crb/r", "User:dev", power("run-workloads"))+","+
		binding("crb/i", all+":ci", power("impersonate"))+`]}`)
	wantPointers(t, got, dev, "/rbac_bindings/0", "/workloads/0", "/rbac_bindings/1")
}

// Four exec steps rest on nine items: eight are shown, with the total.
func TestEscalationPathEvidenceIsBounded(t *testing.T) {
	var workloads, list []string
	subject := "User:dev"
	for i := range 4 {
		list = append(list, binding(fmt.Sprintf("rb/n%d/e", i), subject, power("exec")))
		workloads = append(workloads, fmt.Sprintf(`{"namespace":"n%d","name":"w","replicas":1,"automount_sa_token":true,
			"service_account_names":["a"]}`, i))
		subject = fmt.Sprintf("ServiceAccount:n%d/a", i)
	}
	list = append(list, binding("crb/i", subject, power("impersonate")))
	raw := `{"metadata":{"powers_recorded":true},"workloads":[` + strings.Join(workloads, ",") +
		`],"rbac_bindings":[` + strings.Join(list, ",") + `]}`
	const dev = "k8s-escalation-path:User:dev"
	finds, got := k8sEvidence(t, raw)
	wantPointers(t, got, dev, "/rbac_bindings/0", "/workloads/0", "/rbac_bindings/1", "/workloads/1",
		"/rbac_bindings/2", "/workloads/2", "/rbac_bindings/3", "/rbac_bindings/4") // the goal stays
	if d := dataOf(finds, dev, 0); d["count"] != "9" {
		t.Errorf("first %v", d)
	}
}

// Among equal ways the evidence must not depend on map order.
func TestEscalationEvidenceIsTheSameEveryTime(t *testing.T) {
	list := []string{binding("rb/ci/m", "User:dev", power("mint-tokens"))}
	for i, group := range []string{"ServiceAccount:ci/a", "User:system:serviceaccount:ci:a", "Group:system:serviceaccounts:ci",
		"Group:system:serviceaccounts", "Group:system:authenticated"} {
		list = append(list, binding(fmt.Sprintf("rb/ops/m%d", i), group, power("mint-tokens")),
			binding(fmt.Sprintf("crb/m%d", i), group, power("mint-tokens", "bind")),
			binding(fmt.Sprintf("rb/ops/w%d", i), group, power("write-bindings")))
	}
	for i := range 3 {
		list = append(list, binding(fmt.Sprintf("crb/i%d", i), "ServiceAccount:ops/z", power("impersonate")))
	}
	_, want := k8sEvidence(t, bindings(list...))
	for range 30 {
		if _, got := k8sEvidence(t, bindings(list...)); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v, then %v", want, got)
		}
	}
}

func TestExposureEvidenceOmitsAbsentFields(t *testing.T) {
	_, got := k8sEvidence(t, `{
		"namespaces": [{"name":"a"}],
		"gateways": [{"namespace":"e","name":"g","listeners":[{"name":"h","protocol":"HTTP","port":80}]}],
		"http_routes": [{"namespace":"e","name":"r","parents":[{"name":"gone"}],"backends":[{"namespace":"e","name":"grafana"}]}],
		"ingresses": [{"namespace":"e","name":"i","backends":["grafana"]}],
		"services": [{"namespace":"e","name":"s","type":"LoadBalancer"}],
		"workloads": [{"namespace":"e","name":"w"}]
	}`)
	wantPointers(t, got, "k8s-plain-http-gateway:e/g:h", "/gateways/0")
	wantPointers(t, got, "k8s-exposed-admin-ui:httproute:e/r:e/grafana", "/http_routes/0") // its gateway is not listed
	wantPointers(t, got, "k8s-open-loadbalancer:e/s", "/services/0")
}

// Annotations alone can make an Ingress an ALB one, whatever its class.
func TestIngressEvidenceShowsWhyItIsALB(t *testing.T) {
	for _, annotation := range []string{"listen-ports", "target-type"} {
		finds, _ := k8sEvidence(t, `{"ingresses":[{"namespace":"e","name":"i","class":"corp-lb","tls":false,
			"annotations":{"alb.ingress.kubernetes.io/`+annotation+`":"[{\"HTTP\":80}]"},"backends":["grafana"]}]}`)
		for _, key := range []string{"k8s-admin-ui-unknown-scheme:ingress:e/i:e/grafana", "k8s-plain-http-ingress:e/i"} {
			if d := dataOf(finds, key, 0); d["class"] != "corp-lb" || d["annotation.alb"] != "true" {
				t.Errorf("%s: %s: %v", annotation, key, d)
			}
		}
	}
}

func TestIRSAEvidenceCountsEachAccountOnce(t *testing.T) {
	names := strings.Repeat(`"a",`, 9) + `"b"`
	finds, got := k8sEvidence(t, `{"workloads":[{"namespace":"e","name":"w","run_as_non_root":true,"service_account_names":[`+names+`]}],
		"service_accounts":[{"namespace":"e","name":"a","role_arn":"arn:aws:iam::123456789012:role/app"},
		{"namespace":"e","name":"b","role_arn":"arn:aws:iam::123456789012:role/app"}]}`)
	const key = "k8s-irsa-role:arn:aws:iam::123456789012:role/app:e/w"
	wantPointers(t, got, key, "/workloads/0", "/service_accounts/0", "/service_accounts/1")
	if d := dataOf(finds, key, 0); d["count"] != "" {
		t.Errorf("%v", d)
	}
}
