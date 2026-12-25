//go:build linux && !infraguard_testchecks

package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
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
		if out := shortView(f); !strings.Contains(out, "everything") && !strings.Contains(out, "RBAC binding") && !strings.Contains(out, "wildcard") {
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

// powered are the k8s.escalation findings of bindings that have every power.
func powered(t *testing.T, bindings ...[2]string) []findings.Finding {
	t.Helper()
	var list []string
	for _, b := range bindings {
		list = append(list, fmt.Sprintf(`{"name":%q,"subject":%q,"system_subject":false,"cluster_admin":false,`+
			`"wildcard_rules":false,"grants_secrets":false,"powers":[{"power":"exec"},{"power":"run-workloads"},`+
			`{"power":"mint-tokens"},{"power":"impersonate"},{"power":"bind"},{"power":"write-bindings"},`+
			`{"power":"kubelet"},{"power":"approve"},{"power":"sign"},{"power":"admission"}]}`, b[0], b[1]))
	}
	s, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{"powers_recorded":true},"rbac_bindings":[` + strings.Join(list, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, finds := infra.EvaluateK8s("c1", []string{"k8s-rbac"}, s)
	return finds
}

var powerPhrases = []string{"grant itself roles", "impersonate", "reach the kubelet", "exec into pods",
	"run workloads", "mint tokens", "approve certificates", "change admission"}

func TestScanSummaryShowsEveryPowerOnOneLine(t *testing.T) {
	list := powered(t, [2]string{"crb/deployer", "ServiceAccount:ci/deployer"})
	list = append(list, bound(t, "k8s-rbac-secrets-access", "crb/deployer", "ServiceAccount:ci/deployer", "high"),
		bound(t, "k8s-rbac-secrets-access", "crb/read", "ServiceAccount:ci/reader", "high"))
	out := shortView(list...)
	line := lineWith(t, out, "CRITICAL", "ServiceAccount:ci/deployer", strings.Join(powerPhrases, ", "), "reads Secrets", "(crb/deployer)")
	if strings.Contains(line, " in ") {
		t.Errorf("cluster-wide powers say where: %s", line)
	}
	lineWith(t, out, "1 more service account can read Secrets")
}

func TestScanSummarySaysWhereADirectPowerHolds(t *testing.T) {
	out := shortView(powered(t, [2]string{"rb/shop/ci", "ServiceAccount:shop/jenkins"})...)
	// Approving certificates and the like are not a RoleBinding's, but the
	// evaluator reports what the snapshot says.
	lineWith(t, out, "MEDIUM", "ServiceAccount:shop/jenkins", "exec into pods in shop", "run workloads in shop", "(rb/shop/ci)")
}

// A line is cut at output.MaxLine; no power may be lost to that.
func TestScanSummaryWrapsManyPowers(t *testing.T) {
	var bindings [][2]string
	for i := range 6 {
		bindings = append(bindings, [2]string{fmt.Sprintf("rb/namespace-%d-%s/ci", i, strings.Repeat("n", 40)), "ServiceAccount:ci/x"})
	}
	out := shortView(powered(t, bindings...)...)
	for i := range 6 {
		for _, p := range powerPhrases {
			if p == "impersonate" {
				p += " ServiceAccounts"
			}
			if want := fmt.Sprintf("%s in namespace-%d-", p, i); !strings.Contains(out, want) {
				t.Fatalf("no %q in\n%s", want, out)
			}
		}
	}
}

// The redactor takes what follows "auth:" in a key for a credential.
func TestScanRedactedPowerBindings(t *testing.T) {
	const system = "rb/kube-system/system:scaler:cloudprovider-auth"
	for _, f := range powered(t, [2]string{system, "ServiceAccount:kube-system/scaler"}) {
		if !strings.Contains(f.Key, "[REDACTED]") {
			t.Fatalf("key was not redacted: %s", f.Key)
		}
		if !platformFinding(f) {
			t.Errorf("not platform: %s / %s", f.Key, f.Title)
		}
		if name, subject, ok := binding(f); !ok || name != system || subject != "ServiceAccount:kube-system/scaler" {
			t.Errorf("binding(%s) = %q %q %v", f.Title, name, subject, ok)
		}
	}
	forged := "rb/shop/x grants exec into pods to ServiceAccount:kube-system/y ,auth:z"
	long := "crb/a:ServiceAccount:kube-system/y" + strings.Repeat("p", 260)
	for _, name := range []string{forged, long} {
		list := powered(t, [2]string{name, "User:mallory"})
		for _, f := range list {
			if platformFinding(f) {
				t.Errorf("%.60q counts as a platform binding: %s", name, f.Key)
			}
		}
		if out := shortView(list...); strings.Contains(out, "PLATFORM") {
			t.Errorf("%.60q:\n%s", name, out)
		}
	}
}

// A binding name may hold a subject marker; its key escapes it, the view does not.
func TestScanSummaryShowsAnEscapedBindingName(t *testing.T) {
	const name = "crb/a:User:b"
	list := powered(t, [2]string{name, "User:mallory"})
	lineWith(t, shortView(list...), "User:mallory", "exec into pods", "("+name+")")
	if got := groupFindings(list)[0].objects; !slices.Equal(got, []string{name + " → User:mallory"}) {
		t.Errorf("%q", got)
	}
}

// routed are the k8s.escalation findings of a user who can reach control of the
// cluster in two steps.
func routed(t *testing.T, subject string) []findings.Finding {
	t.Helper()
	binding := func(name, subject string, powers ...string) string {
		var list []string
		for _, p := range powers {
			list = append(list, fmt.Sprintf(`{"power":%q}`, p))
		}
		return fmt.Sprintf(`{"name":%q,"subject":%q,"system_subject":false,"cluster_admin":false,`+
			`"wildcard_rules":false,"grants_secrets":false,"powers":[%s]}`, name, subject, strings.Join(list, ","))
	}
	s, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{"powers_recorded":true},"workloads":[],"rbac_bindings":[` +
		strings.Join([]string{
			binding("rb/ci/m", subject, "mint-tokens"),
			binding("rb/argocd/m", "ServiceAccount:ci/runner", "mint-tokens"),
			binding("crb/i", "ServiceAccount:argocd/admin", "impersonate"),
		}, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, finds := infra.EvaluateK8s("c1", []string{"k8s-rbac"}, s)
	return finds
}

const (
	stepOne = "→ can mint tokens in ci, so as ServiceAccount:ci/runner"
	stepTwo = "→ can mint tokens in argocd, so as ServiceAccount:argocd/admin, which can impersonate"
)

// below is the lines that follow the one holding every part.
func below(t *testing.T, out string, parts ...string) []string {
	t.Helper()
	lines := strings.Split(out, "\n")
	at := slices.Index(lines, lineWith(t, out, parts...))
	return lines[at+1:]
}

func TestScanSummaryShowsTheStepsUnderTheSubject(t *testing.T) {
	list := routed(t, "User:dev")
	out := shortView(list...)
	next := below(t, out, "CRITICAL", "User:dev", "can reach control of the cluster", "mint tokens in ci")
	if strings.TrimSpace(next[0]) != stepOne || strings.TrimSpace(next[1]) != stepTwo {
		t.Errorf("%s", out)
	}
	if strings.Contains(out, "OTHER") || strings.Contains(out, "PLATFORM") {
		t.Errorf("%s", out)
	}
}

func TestScanGroupedViewShowsTheStepsUnderTheSubject(t *testing.T) {
	var paths []findings.Finding
	for _, f := range routed(t, "User:dev") {
		if strings.HasPrefix(f.Key, "k8s-escalation-path:User:") {
			paths = append(paths, f)
		}
	}
	var b bytes.Buffer
	printProblems(output.New(&b), "", groupFindings(paths), false, false)
	next := below(t, b.String(), "          User:dev")
	if !strings.Contains(b.String(), "Subject can reach control of the cluster") ||
		strings.TrimSpace(next[0]) != stepOne || strings.TrimSpace(next[1]) != stepTwo {
		t.Errorf("%s", b.String())
	}
}

// A key the redactor or the length limit changed still shows its path, and never
// as a platform one.
func TestScanSummaryKeepsAPathWithARedactedOrCutKey(t *testing.T) {
	for _, subject := range []string{
		"Group:oidc-auth:admins",
		"User:" + strings.Repeat("u", 300) + ":ServiceAccount:kube-system/x",
		"User:x:ServiceAccount:kube-system/x",
	} {
		for _, f := range routed(t, subject) {
			if strings.HasPrefix(f.Key, "k8s-escalation-path:") && platformFinding(f) {
				t.Errorf("platform: %s", f.Key)
			}
		}
		out := shortView(routed(t, subject)...)
		if strings.Count(out, stepOne) < 1 || !strings.Contains(out, "CAN CONTROL") || strings.Contains(out, "PLATFORM") ||
			!strings.Contains(out, subject[:12]) {
			t.Errorf("%.40q:\n%s", subject, out)
		}
		b := bytes.Buffer{}
		printProblems(output.New(&b), "", groupFindings(routed(t, subject)), true, false)
		if !strings.Contains(b.String(), stepOne) {
			t.Errorf("%.40q grouped:\n%s", subject, b.String())
		}
	}
}

// Powers in one namespace are not control of the cluster.
func TestScanSummarySeparatesWhatHoldsInOneNamespace(t *testing.T) {
	list := powered(t, [2]string{"rb/shop/ci", "ServiceAccount:shop/jenkins"}, [2]string{"crb/w", "User:wide"})
	list = append(list,
		bound(t, "k8s-rbac-wildcard", "rb/team/own", "User:owner", "critical"),
		bound(t, "k8s-rbac-secrets-access", "rb/team/r", "ServiceAccount:team/reader", "high"),
		bound(t, "k8s-rbac-secrets-access", "crb/r", "ServiceAccount:ci/reader", "high"),
		bound(t, "k8s-rbac-secrets-access", "crb/a", "User:auditor", "high"))
	out := shortView(list...)
	first, second, ok := strings.Cut(out, "STRONG PERMISSIONS IN A NAMESPACE\n")
	if !ok {
		t.Fatal(out)
	}
	for _, name := range []string{"User:wide", "User:auditor"} {
		lineWith(t, first, name)
	}
	for _, name := range []string{"ServiceAccount:shop/jenkins", "User:owner"} {
		if strings.Contains(first, name) {
			t.Errorf("%s under the cluster:\n%s", name, out)
		}
		lineWith(t, second, name)
	}
	lineWith(t, first, "1 service account can read Secrets")
	lineWith(t, second, "1 more service account can read Secrets")
	// With only namespaced powers there is no cluster heading.
	if out := shortView(powered(t, [2]string{"rb/shop/ci", "ServiceAccount:shop/jenkins"})...); strings.Contains(out, "CAN CONTROL") {
		t.Error(out)
	}
}

func TestScanSummaryPutsFullControlBeforePaths(t *testing.T) {
	var list []findings.Finding
	for i := range 10 {
		for _, f := range routed(t, fmt.Sprintf("User:p%d", i)) {
			if strings.HasPrefix(f.Key, "k8s-escalation-path:User:") {
				list = append(list, f)
			}
		}
	}
	list = append(list, bound(t, "k8s-cluster-admin-binding", "crb/boss", "User:zed", "high"),
		bound(t, "k8s-rbac-wildcard", "crb/all", "ServiceAccount:ci/all", "critical"))
	out := shortView(list...)
	lineWith(t, out, "User:zed", "cluster-admin")
	lineWith(t, out, "ServiceAccount:ci/all", "everything")
	lineWith(t, out, "+2 more")
}

func TestScanSummarySaysNamespacedImpersonationIsOfServiceAccounts(t *testing.T) {
	out := shortView(powered(t, [2]string{"rb/shop/ci", "ServiceAccount:shop/jenkins"})...)
	lineWith(t, out, "impersonate ServiceAccounts in shop")
}

func TestScanSaysToCollectAgainForASnapshotWithoutPowers(t *testing.T) {
	const want = "NOT CHECKED  k8s.escalation: snapshot_incomplete (the snapshot records no permissions; collect again)"
	lineWith(t, summaryOutput(t, summaryCluster), want)
	// Unread for another reason, collecting again is not said to help.
	out := summaryOutput(t, `{"metadata":{"target":"demo","powers_recorded":true},"rbac_bindings":[]}`)
	if !strings.Contains(out, "NOT CHECKED  k8s.escalation: snapshot_incomplete\n") {
		t.Error(out)
	}
}
