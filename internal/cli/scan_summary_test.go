//go:build linux && !infraguard_testchecks

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// summaryCluster has one of each thing the short k8s view groups differently.
const summaryCluster = `{"metadata":{"target":"demo"},
"workloads":[
 {"namespace":"hss","name":"daemonset/guard","replicas":3,"privileged":true,"host_namespace":true,"run_as_non_root":false,"host_path_mounts":true,"automount_sa_token":true,"writable_rootfs":true,"exposed_ai_port":false,"service_account_names":["default"]},
 {"namespace":"mon","name":"daemonset/logs","privileged":false,"host_namespace":false,"run_as_non_root":false,"host_path_mounts":true,"automount_sa_token":true,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["default"]},
 {"namespace":"kube-system","name":"daemonset/csi","privileged":true,"host_namespace":false,"run_as_non_root":true,"host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":false,"service_account_names":["default"]}],
"rbac_bindings":[
 {"name":"crb/creator","subject":"User:alice","system_subject":false,"cluster_admin":true,"wildcard_rules":true,"grants_secrets":true},
 {"name":"crb/argo","subject":"ServiceAccount:argocd/argo","system_subject":false,"cluster_admin":false,"wildcard_rules":true,"grants_secrets":true},
 {"name":"crb/graf","subject":"ServiceAccount:mon/grafana","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":true},
 {"name":"crb/state","subject":"ServiceAccount:mon/state","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":true},
 {"name":"rb/kube-system/system:scaler:cloudprovider-auth","subject":"ServiceAccount:kube-system/scaler","system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":true}],
"network_policies":[{"namespace":"mon","policy_count":0}],
"namespaces":[],"service_accounts":[],"gateways":[],"http_routes":[],
"ingresses":[{"namespace":"mon","name":"graf-ing","class":"nginx","tls":false,"annotations":{},"backends":["grafana"]}],
"services":[]}`

func summaryOutput(t *testing.T, body string, extra ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, errs := run(env(nil), append([]string{"scan", "k8s", "--snapshot", p}, extra...)...)
	if errs != "" {
		t.Fatalf("stderr: %s", errs)
	}
	return out
}

// lineWith is the one output line holding every part.
func lineWith(t *testing.T, out string, parts ...string) string {
	t.Helper()
	var found []string
next:
	for _, line := range strings.Split(out, "\n") {
		for _, p := range parts {
			if !strings.Contains(line, p) {
				continue next
			}
		}
		found = append(found, line)
	}
	if len(found) != 1 {
		t.Fatalf("lines with %q: %d\n%s", parts, len(found), out)
	}
	return found[0]
}

func TestScanSummaryIsOneLinePerThingThatCanHappen(t *testing.T) {
	out := summaryOutput(t, summaryCluster)

	// The route is one line, whatever is wrong with it.
	lineWith(t, out, "HIGH", "ingress mon/graf-ing", "admin UI mon/grafana", "plain HTTP")
	// One line per subject, with everything it can do.
	lineWith(t, out, "CRITICAL", "User:alice", "everything, cluster-admin", "crb/creator")
	lineWith(t, out, "CRITICAL", "ServiceAccount:argocd/argo", "everything", "crb/argo")
	lineWith(t, out, "HIGH", "2 more service accounts can read Secrets")
	// One line per workload that can reach the node.
	lineWith(t, out, "CRITICAL", "hss/daemonset/guard (x3 pods)", "privileged, host namespaces, host disk")
	lineWith(t, out, "HIGH", "mon/daemonset/logs", "host disk")
	// Hardening is counted, not listed.
	lineWith(t, out, "2 mount a ServiceAccount token", "2 may run as root", "1 writable root filesystem")
	lineWith(t, out, "1 namespace without NetworkPolicy")
	// Platform is counted: the csi workload and the scaler binding.
	lineWith(t, out, "PLATFORM", "1 critical", "1 high")

	for _, gone := range []string{"Fix:", "mon/grafana  ", "csi", "scaler", "RBAC binding"} {
		if strings.Contains(out, gone) {
			t.Errorf("%q is in the short view:\n%s", gone, out)
		}
	}
	if n := strings.Count(out, "hss/daemonset/guard"); n != 1 {
		t.Errorf("guard is listed %d times", n)
	}
	if !strings.Contains(out, "Details and fixes: --all") {
		t.Errorf("no way to the details:\n%s", out)
	}
}

// The redactor takes "provider-auth:" for a credential and masks the key. The
// binding is still named, and still a platform one.
func TestScanRedactedSystemBindingIsNamedAndPlatform(t *testing.T) {
	out := summaryOutput(t, summaryCluster, "--all")
	at := strings.Index(out, "PLATFORM COMPONENTS")
	want := "rb/kube-system/system:scaler:cloudprovider-auth → ServiceAccount:kube-system/scaler"
	if at < 0 || !strings.Contains(out[at:], want) || strings.Contains(out, "RBAC binding rb/") {
		t.Fatalf("%s", out)
	}
}

// What no section knows is still printed.
func TestScanSummaryKeepsOtherFindings(t *testing.T) {
	out := summaryOutput(t, `{"metadata":{"target":"demo"},"workloads":[{"namespace":"ai","name":"deployment/llm","privileged":false,"host_namespace":false,"run_as_non_root":true,"host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,"exposed_ai_port":true,"service_account_names":["default"]}]}`)
	lineWith(t, out, "HIGH", "Workload declares an AI service port")
	if !strings.Contains(out, "ai/deployment/llm") {
		t.Fatalf("%s", out)
	}
}
