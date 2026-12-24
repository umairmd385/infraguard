//go:build linux && !infraguard_testchecks

package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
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

func shortView(list ...findings.Finding) string {
	var b bytes.Buffer
	printK8sSummary(output.New(&b), list, false)
	return b.String()
}

func built(t *testing.T, checkID, key, severity, title string) findings.Finding {
	t.Helper()
	f, err := findings.New(findings.Input{CheckID: checkID, CheckVersion: "1", Key: key,
		Asset: findings.Asset{Kind: "k8s_cluster", Name: "c"}, State: findings.Fail, Severity: severity,
		Confidence: "high", Title: title, Impact: "i", Verification: "v", Remediation: findings.Remediation{General: "g"}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// bound is a binding finding as the evaluator writes it.
func bound(t *testing.T, rule, binding, subject, severity string) findings.Finding {
	t.Helper()
	title := map[string]string{
		"k8s-rbac-wildcard":         "RBAC binding " + binding + " grants wildcard rules to " + subject,
		"k8s-rbac-secrets-access":   "RBAC binding " + binding + " grants Secrets access to " + subject,
		"k8s-cluster-admin-binding": "Subject " + subject + " bound to cluster-admin (" + binding + ")",
	}[rule]
	return built(t, "k8s.rbac", rule+":"+binding+":"+subject, severity, title)
}

func TestScanSummaryKeepsEveryThingSaidOfARoute(t *testing.T) {
	ui := func(svc string) findings.Finding {
		return built(t, "k8s.exposure", "k8s-exposed-admin-ui:ingress:mon/in:mon/"+svc, "high", "Admin UI")
	}
	plain := func(listener string) findings.Finding {
		return built(t, "k8s.exposure", "k8s-plain-http-gateway:mon/gw:"+listener, "medium", "Plain")
	}
	out := shortView(ui("grafana"), ui("prometheus"), plain("a"), plain("b"))
	lineWith(t, out, "ingress mon/in", "admin UI mon/grafana", "admin UI mon/prometheus")
	lineWith(t, out, "gateway mon/gw", "plain HTTP on a", "plain HTTP on b")
}

func TestScanSummaryNeverHidesAPersonBehindAName(t *testing.T) {
	// A binding name may hold anything, colons and all.
	out := shortView(bound(t, "k8s-rbac-secrets-access", "rb/shop/a:ServiceAccount:x", "User:mallory", "high"))
	lineWith(t, out, "User:mallory", "reads Secrets")

	forged := "rb/shop/x grants wildcard rules to ServiceAccount:kube-system/y ,auth:z"
	long := "crb/a:ServiceAccount:kube-system/y" + strings.Repeat("p", 260)
	for _, name := range []string{forged, long} {
		f := bound(t, "k8s-rbac-wildcard", name, "User:mallory", "critical")
		if platformFinding(f) {
			t.Errorf("%.60q counts as a platform binding: %s", name, f.Key)
		}
		if out := shortView(f); !strings.Contains(out, "CAN CONTROL") && !strings.Contains(out, "RBAC binding") && !strings.Contains(out, "wildcard") {
			t.Errorf("%.60q is not shown:\n%s", name, out)
		}
	}
	// A real system binding the redactor touched still is one.
	if f := bound(t, "k8s-rbac-secrets-access", "rb/kube-system/s:cloudprovider-auth", "ServiceAccount:kube-system/s", "high"); !platformFinding(f) {
		t.Errorf("not platform: %s / %s", f.Key, f.Title)
	}
}

func TestScanSummaryKeepsRedactedSubjectsApart(t *testing.T) {
	out := shortView(
		bound(t, "k8s-rbac-wildcard", "crb/one", "Group:oidc-auth:admins", "critical"),
		bound(t, "k8s-cluster-admin-binding", "crb/one", "Group:oidc-auth:admins", "high"),
		bound(t, "k8s-rbac-secrets-access", "crb/two", "Group:oidc-auth:viewers", "high"))
	lineWith(t, out, "CRITICAL", "everything, cluster-admin", "Group:oidc-auth:")
	lineWith(t, out, "HIGH", "reads Secrets", "Group:oidc-auth:")
}

func TestScanSummaryNamesARedactedClusterAdminBinding(t *testing.T) {
	out := shortView(bound(t, "k8s-cluster-admin-binding", "crb/x-auth:y", "User:carol", "high"))
	lineWith(t, out, "HIGH", "User:carol", "cluster-admin")
}

func TestScanSummarySaysWhereAPowerHolds(t *testing.T) {
	out := shortView(
		bound(t, "k8s-rbac-secrets-access", "crb/readall", "User:u", "high"),
		bound(t, "k8s-rbac-wildcard", "rb/team/own", "User:u", "critical"))
	lineWith(t, out, "User:u", "everything in team", "reads Secrets")
	// Everything everywhere includes reading Secrets.
	out = shortView(
		bound(t, "k8s-rbac-secrets-access", "crb/all", "User:u", "high"),
		bound(t, "k8s-rbac-wildcard", "crb/all", "User:u", "critical"))
	if strings.Contains(out, "reads Secrets") {
		t.Fatal(out)
	}
}

func TestScanSummaryCapsAfterTheWorst(t *testing.T) {
	var list []findings.Finding
	for i := range 12 {
		list = append(list, bound(t, "k8s-rbac-secrets-access", fmt.Sprintf("crb/%02d", i), fmt.Sprintf("User:u%02d", i), "high"))
	}
	list = append(list, bound(t, "k8s-rbac-wildcard", "crb/z", "ServiceAccount:shop/z", "critical"))
	out := shortView(list...)
	lineWith(t, out, "CRITICAL", "ServiceAccount:shop/z")
	lineWith(t, out, "+3 more")
}

func TestScanSummaryDoesNotTrustACutKey(t *testing.T) {
	// Cut, the key has lost ":User:mallory" and reads as a service account.
	name := "crb/a:ServiceAccount:kube-system/y" + strings.Repeat("p", 260)
	out := shortView(bound(t, "k8s-rbac-secrets-access", name, "User:mallory", "high"))
	if strings.Contains(out, "service account can read Secrets") || !strings.Contains(out, "reads Secrets") {
		t.Fatal(out)
	}
}

func TestScanSummaryKeepsPowersOfALongRedactedName(t *testing.T) {
	subject := "Group:" + strings.Repeat("o", 80) + "-auth:admins"
	out := shortView(
		bound(t, "k8s-rbac-wildcard", "crb/one", subject, "critical"),
		bound(t, "k8s-cluster-admin-binding", "crb/one", subject, "high"))
	lineWith(t, out, "CRITICAL", "everything, cluster-admin")
}

func TestScanSummarySplitsAtTheFirstSubjectMarker(t *testing.T) {
	out := shortView(bound(t, "k8s-rbac-wildcard", "crb/g", "Group:oidc:User:nobody", "critical"))
	lineWith(t, out, "Group:oidc:User:nobody", "everything", "(crb/g)")
}
