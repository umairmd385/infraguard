//go:build linux && !infraguard_testchecks

package cli

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/scan"
)

const scanHost = `{"metadata":{"target":"node-1","exported_at":"2026-01-02T03:04:05Z"},` +
	`"ssh":{"permit_root_login":true,"password_authentication":false},` +
	`"sysctl":{"kptr_restrict":0,"suid_dumpable":0}}`

// scanFile writes a snapshot into a world-writable directory, which a scan
// must accept and leave as it found it.
func scanFile(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "snap.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanSnapshotPrintsRankedFindings(t *testing.T) {
	p := scanFile(t, scanHost)
	code, out, errs := run(env(nil), "scan", "host", "--snapshot", p)
	if code != engine.ExitFindings {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	high, medium := strings.Index(out, "HIGH "), strings.Index(out, "MEDIUM ")
	if high < 0 || medium < 0 || high > medium {
		t.Fatalf("order: %s", out)
	}
	if first, _, _ := strings.Cut(out[high:], "\n"); !strings.Contains(strings.ToLower(first), "root") {
		t.Fatalf("first HIGH line: %q", first)
	}
	for _, want := range []string{
		"Scanned: host node-1 (collected 2026-01-02T03:04:05Z)\n",
		"\n          Fix: ",
		"Quick scan: no approval recorded, result not tamper-evident.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(p))
	if err != nil || len(entries) != 1 {
		t.Fatalf("files were created: %v %v", entries, err)
	}
}

func TestScanSaysWhatWasNotChecked(t *testing.T) {
	code, out, errs := run(env(nil), "scan", "host", "--snapshot", scanFile(t, gateSnapshot))
	if code != engine.ExitIncomplete {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	for _, want := range []string{
		"Scanned: host unnamed\n",
		"NOT CHECKED  host.ssh: snapshot_incomplete\n",
		"NOT CHECKED  host.docker: snapshot_incomplete\n",
		"no findings · 2 areas not checked\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
}

func TestScanCountsLowSeverityAndHonoursFailOn(t *testing.T) {
	p := scanFile(t, scanHost)
	code, out, errs := run(env(nil), "scan", "host", "--snapshot="+p, "--fail-on", "critical")
	if code != engine.ExitIncomplete { // docker is still unread
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	if !strings.Contains(out, "1 high, 1 medium · 1 area not checked\n") {
		t.Fatalf("counts: %s", out)
	}
	k8s := scanFile(t, `{"metadata":{"exported_at":"yesterday"}}`)
	if _, out, _ := run(env(nil), "scan", "k8s", "--snapshot", k8s); !strings.Contains(out, "Scanned: k8s unnamed\n") {
		t.Fatalf("an unparsable time was printed: %s", out)
	}
}

func TestScanMatchesAudit(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"host.json": scanHost, "host.yaml": `version: 1
project: {name: gates, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
infra: {snapshot_file: host.json}
reporting: {output_directory: ./reports, formats: [json]}
`} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, out, errs := run(env(nil), "audit", "--config", filepath.Join(d, "host.yaml"))
	m, err := filepath.Glob(filepath.Join(d, "reports", "*", "report.json"))
	if err != nil || len(m) != 1 {
		t.Fatalf("no report: %v %s %s", err, out, errs)
	}
	scanned, err := scan.Judge(scan.Host, []byte(scanHost))
	if err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, f := range gateDecode(t, m[0]).Findings {
		want = append(want, f.Fingerprint)
	}
	for _, f := range scanned.Findings {
		got = append(got, f.Fingerprint)
	}
	slices.Sort(want)
	slices.Sort(got)
	if len(want) == 0 || !slices.Equal(want, got) {
		t.Fatalf("audit %v, scan %v", want, got)
	}
}

func TestScanUsage(t *testing.T) {
	p := scanFile(t, scanHost)
	for _, args := range [][]string{
		{"scan"},
		{"scan", "web", "--snapshot", p},
		{"scan", "k8s", "aws", "--snapshot", p},
		{"scan", "k8s", "--snapshot"},
		{"scan", "--snapshot", p},
		{"scan", "host", "--snapshot", p, "--fail-on", "severe"},
		{"scan", "host", "--snapshot", p, "--snapshot", p},
		{"scan", "host", "--snapshot", p + ".missing"},
		{"scan", "aws", "--snapshot", p},
	} {
		if code, out, _ := run(env(nil), args...); code != ExitInvalid || out != "" {
			t.Errorf("%v: exit %d, out %q", args, code, out)
		}
	}
}

// k8sFile writes a snapshot with the given workloads, each run as root.
func k8sFile(t *testing.T, workloads ...string) string {
	t.Helper()
	return scanFile(t, `{"metadata":{"target":"c1","powers_recorded":true},"workloads":[`+strings.Join(workloads, ",")+
		`],"rbac_bindings":[],"network_policies":[],"namespaces":[],"service_accounts":[],`+
		`"services":[],"ingresses":[],"gateways":[],"http_routes":[]}`)
}

func rootWorkloads(n int) []string {
	all := make([]string, n)
	for i := range all {
		all[i] = fmt.Sprintf(`{"namespace":"shop","name":"w%04d","replicas":1,"privileged":false,"host_namespace":false,`+
			`"run_as_non_root":false,"host_path_mounts":false,"automount_sa_token":false,"writable_rootfs":false,`+
			`"exposed_ai_port":false,"service_account_names":[]}`, i)
	}
	return all
}

func TestScanOutputIsShort(t *testing.T) {
	code, out, errs := run(env(nil), "scan", "k8s", "--snapshot", k8sFile(t, rootWorkloads(500)...))
	if n := strings.Count(out, "\n"); n >= 20 {
		t.Fatalf("exit %d, %d lines: %s %s", code, n, out, errs)
	}
	for _, want := range []string{"\nHARDENING\n  500 may run as root\n", "\nDetails and fixes: --all · Full report: --out DIR\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	for _, unwanted := range []string{"left out", "PLATFORM", "shop/w0005", "Fix:"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q in %s", unwanted, out)
		}
	}
}

func TestScanAllShowsEveryObject(t *testing.T) {
	workloads := append(rootWorkloads(30), `{"namespace":"kube-system","name":"agent","run_as_non_root":false,"writable_rootfs":true}`)
	_, out, errs := run(env(nil), "scan", "k8s", "--snapshot", k8sFile(t, workloads...), "--all")
	for i := range 30 {
		if name := fmt.Sprintf("shop/w%04d", i); !strings.Contains(out, name) {
			t.Fatalf("missing %s: %s %s", name, out, errs)
		}
	}
	platform := out[max(0, strings.Index(out, "PLATFORM COMPONENTS")):]
	for _, want := range []string{"          kube-system/agent", "          Fix: Set securityContext.readOnlyRootFilesystem"} {
		if !strings.Contains(platform, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "more\n") || strings.Contains(out, "Every object") {
		t.Errorf("collapsed with --all: %s", out)
	}
}

func TestScanPlatformIsListedAndStillFails(t *testing.T) {
	p := k8sFile(t, `{"namespace":"kube-system","name":"proxy","privileged":true,"run_as_non_root":true}`)
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "\nPLATFORM (Kubernetes' own namespaces): 1 critical\n"},
		{[]string{"--all"}, "\nPLATFORM COMPONENTS (kube-system and Kubernetes' own namespaces)\n" +
			"CRITICAL  Privileged workload                                    1\n          kube-system/proxy\n"},
	} {
		code, out, errs := run(env(nil), append([]string{"scan", "k8s", "--snapshot", p}, c.args...)...)
		if code != engine.ExitFindings || !strings.Contains(out, c.want) {
			t.Errorf("%v: exit %d, missing %q in %s %s", c.args, code, c.want, out, errs)
		}
		if strings.Contains(out, "TAKE OVER") || strings.Contains(out, "YOUR WORKLOADS") {
			t.Errorf("%v: a platform finding is listed as the user's: %s", c.args, out)
		}
	}
}

func TestScanCountsHardeningInsteadOfListingIt(t *testing.T) {
	p := k8sFile(t,
		`{"namespace":"shop","name":"a","run_as_non_root":true,"writable_rootfs":true}`,
		`{"namespace":"shop","name":"b","run_as_non_root":true,"writable_rootfs":true}`)
	_, out, errs := run(env(nil), "scan", "k8s", "--snapshot", p)
	if !strings.Contains(out, "  2 writable root filesystems\n") ||
		strings.Contains(out, "shop/a") || strings.Contains(out, "Fix") ||
		!strings.Contains(out, "2 low · ") {
		t.Fatalf("%s %s", out, errs)
	}
}

func TestScanCleansObjectNames(t *testing.T) {
	p := k8sFile(t, `{"namespace":"a\u001b[31m\u202eb","name":"w","privileged":true}`)
	for _, args := range [][]string{{"scan", "k8s", "--snapshot", p}, {"scan", "k8s", "--snapshot", p, "--all"}} {
		_, out, errs := run(env(nil), args...)
		if !strings.Contains(out, "a [31m b/w#") || strings.ContainsAny(out+errs, "\x1b\u202e") {
			t.Fatalf("%q %q", out, errs)
		}
	}
}

func TestScanCountsOmittedAsNotChecked(t *testing.T) {
	_, out, errs := run(env(nil), "scan", "k8s", "--snapshot", k8sFile(t, rootWorkloads(2005)...))
	for _, want := range []string{
		"NOT CHECKED  k8s.workloads: 5 medium findings left out by a limit\n",
		"Findings, platform included: 2000 medium · 1 area not checked\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s %s", want, out, errs)
		}
	}
	if strings.Contains(out, "were left out") {
		t.Errorf("the total is repeated, or urgent findings are said to be left out: %s", out)
	}
}

func TestScanKeepsTitleDetail(t *testing.T) {
	finding := func(key, severity, title string) findings.Finding {
		return findings.Finding{Key: key, Severity: severity, Title: title, Remediation: findings.Remediation{General: "fix it"}}
	}
	r := scan.Result{Kind: scan.AWS, Target: "123456789012", Findings: []findings.Finding{
		finding("vpc-open-admin-port:sg-1:22", "high", "Security group sg-1 permits SSH 22 (attached to 3 network interfaces, 1 with a public IP)"),
		finding("vpc-open-data-port:sg-2:5432", "low", "Security group sg-2 permits 5432 (attached to no network interface)"),
		finding("k8s-root-container:shop/deployment/a", "medium", "Workload shop/deployment/a (x4 pods) may run as UID 0 (runAsNonRoot disabled)"),
		finding("k8s-cluster-admin-binding:crb/x:User:u", "high", "Subject User:u bound to cluster-admin (crb/x)"),
		finding("root-mfa-disabled", "critical", "AWS root user MFA is disabled"),
		finding("docker-unencrypted-tcp", "low", "Docker daemon listens on unencrypted TCP socket (2375)"),
	}}
	var b bytes.Buffer
	renderScan(output.New(&b), r, engine.Summary{}, false)
	out := b.String()
	for _, want := range []string{
		"Fix first: 1 critical, 2 high, 1 medium problems\n",
		"CRITICAL  Root user has no MFA                                   1\n          Fix: fix it\n",
		"          sg-1:22 (attached to 3 network interfaces, 1 with a public IP)\n",
		"          shop/deployment/a (x4 pods)\n",
		"          crb/x → User:u\n",
		"  (2375)\n",
		"Findings, platform included: 1 critical, 2 high, 1 medium, 2 low · 0 areas not checked\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	for _, unwanted := range []string{"YOUR WORKLOADS", "in your workloads"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q in %s", unwanted, out)
		}
	}
}

// Redaction works on whole lines and must not eat a count.
func TestScanEveryProblemLineKeepsItsCount(t *testing.T) {
	for rule := range ruleTitles {
		for _, severity := range []string{"high", "low"} {
			var b bytes.Buffer
			printProblem(output.New(&b), problem{rule: rule, title: ruleTitles[rule], severity: severity, count: 7}, false, false)
			if !strings.Contains(b.String(), ruleTitles[rule]) || !strings.HasSuffix(b.String(), " 7\n") {
				t.Errorf("%s: %q", rule, b.String())
			}
		}
	}
}

// crowdedSnapshot has more k8s.workloads findings than a run holds, one info
// finding of a later check and one critical RBAC binding after that.
func crowdedSnapshot(exportedAt string) string {
	workloads := append(rootWorkloads(2005), `{"namespace":"shop","name":"irsa","run_as_non_root":true,"service_account_names":["s"]}`)
	return `{"metadata":{"target":"c1","exported_at":"` + exportedAt + `"},"workloads":[` + strings.Join(workloads, ",") + `],` +
		`"rbac_bindings":[{"name":"crb/all","subject":"User:eve","wildcard_rules":true}],` +
		`"service_accounts":[{"namespace":"shop","name":"s","role_arn":"arn:aws:iam::123456789012:role/r"}],` +
		`"network_policies":[],"namespaces":[],"services":[],"ingresses":[],"gateways":[],"http_routes":[]}`
}

// keptAcrossChecks asserts that the crowded check left room for the others.
func keptAcrossChecks(t *testing.T, list []findings.Finding) {
	t.Helper()
	keys := map[string]bool{}
	for _, f := range list {
		rule, _, _ := strings.Cut(f.Key, ":")
		keys[rule] = true
	}
	if len(list) != findings.MaxFindings || !keys["k8s-rbac-wildcard"] || !keys["k8s-irsa-role"] {
		t.Fatalf("%d findings of %v", len(list), keys)
	}
}

func TestScanOneCheckCannotCrowdOutTheOthers(t *testing.T) {
	body := crowdedSnapshot("2026-01-02T03:04:05Z")
	code, out, errs := run(env(nil), "scan", "k8s", "--snapshot", scanFile(t, body))
	if code != engine.ExitFindings {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	r, err := scan.Judge(scan.K8s, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	keptAcrossChecks(t, r.Findings)
}

// auditK8s audits a snapshot of cluster c1 with the given modules.
func auditK8s(t *testing.T, snapshot, modules string) (code int, reportPath string) {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	const doc = "approved\n"
	for name, body := range map[string]string{
		"k8s.json":     snapshot,
		"approval.txt": doc,
		"grants.yaml": fmt.Sprintf(`version: 1
grants:
  - {id: G-K8S, activity: kubernetes, network: cluster, assets: [c1], activities: [k8s-readonly-audit],
     not_before: "%s", not_after: "%s", approved_by: secops, reference: CHG-1,
     document: approval.txt, document_sha256: "%x"}
`, now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339), sha256.Sum256([]byte(doc))),
		"k8s.yaml": `version: 1
project: {name: crowd, environment: production}
scope: {clusters: [c1]}
assessment: {activity: kubernetes, network: cluster, modules: [` + modules + `]}
infra: {snapshot_file: k8s.json, max_snapshot_age: 1h}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
reporting: {output_directory: ./reports, formats: [json]}
`} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errs := run(env(nil), "audit", "--config", filepath.Join(d, "k8s.yaml"))
	m, err := filepath.Glob(filepath.Join(d, "reports", "*", "report.json"))
	if err != nil || len(m) != 1 {
		t.Fatalf("exit %d, %v: %s %s", code, err, out, errs)
	}
	return code, m[0]
}

func TestAuditOneCheckCannotCrowdOutTheOthers(t *testing.T) {
	code, path := auditK8s(t, crowdedSnapshot(time.Now().UTC().Format(time.RFC3339)), "k8s-workloads, k8s-rbac")
	if code != engine.ExitFindings {
		t.Fatalf("exit %d", code)
	}
	rep := gateDecode(t, path)
	keptAcrossChecks(t, rep.Findings)
	left := 0
	for _, o := range rep.Omitted.ByCheck {
		if o.CheckID != "k8s.workloads" || o.Severity != "medium" {
			t.Errorf("left out: %+v", o)
		}
		left += o.Count
	}
	if left == 0 || left != rep.Omitted.Findings {
		t.Fatalf("omitted %+v", rep.Omitted)
	}
}

// Redaction eats what follows "auth:" or "secret:" in a key; the title still
// names the objects.
func TestScanNamesObjectsOfRedactedKeys(t *testing.T) {
	p := scanFile(t, `{"metadata":{"target":"c1"},"workloads":[{"namespace":"shop","name":"web","run_as_non_root":true,"service_account_names":["s"]}],`+
		`"rbac_bindings":[],"network_policies":[],"namespaces":[],`+
		`"service_accounts":[{"namespace":"shop","name":"s","role_arn":"arn:aws:iam::123456789012:role/app-secret"}],`+
		`"services":[],"ingresses":[{"namespace":"shop","name":"auth","tls":true,"backends":["grafana"]}],"gateways":[],"http_routes":[]}`)
	_, out, errs := run(env(nil), "scan", "k8s", "--snapshot", p, "--all")
	for _, want := range []string{
		"          Admin or database UI shop/grafana is routed externally by ingress shop/auth\n",
		"          Workload shop/web is annotated with IAM role app-secret\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s %s", want, out, errs)
		}
	}
}

func TestScanSaysUrgentFindingsWereLeftOut(t *testing.T) {
	r := scan.Result{Kind: scan.K8s, Target: "c1",
		Checks:   []findings.Check{{ID: "k8s.rbac", State: findings.Fail}},
		Findings: []findings.Finding{{Key: "k8s-root-container:shop/a", Severity: "medium"}},
		Omitted: findings.Omitted{Findings: 145, ByCheck: []findings.OmittedCount{
			{CheckID: "k8s.rbac", Severity: "critical", Count: 15}, {CheckID: "k8s.rbac", Severity: "high", Count: 129},
		}},
	}
	render := func(all bool) string {
		var b bytes.Buffer
		renderScan(output.New(&b), r, engine.Summary{}, all)
		return b.String()
	}
	if out := render(false); !strings.Contains(out, "Critical or high findings were left out (see NOT CHECKED)\n") {
		t.Errorf("no notice in the short view: %s", out)
	}
	out := render(true)
	for _, want := range []string{
		"Fix first: 1 medium problem in your workloads · critical or high findings were left out (see NOT CHECKED)\n",
		"NOT CHECKED  k8s.rbac: 15 critical, 129 high findings left out by a limit\n",
		// One the checks do not account for still has its count.
		"1 other finding left out by a limit\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	r.Findings = nil // nothing to fix first
	if out := render(true); !strings.Contains(out, "Critical or high findings were left out (see NOT CHECKED)\n") {
		t.Errorf("no notice: %s", out)
	}
}

func TestScanListsOpenSubjectsAndPublicGroupsFirst(t *testing.T) {
	var list []findings.Finding
	add := func(key, title string) {
		list = append(list, findings.Finding{Key: key, Severity: "high", Title: title, Remediation: findings.Remediation{General: "fix"}})
	}
	for _, s := range []string{"a:User:u", "b:User:system:serviceaccountant", "w:Group:system:unauthenticated", "x:User:system:anonymous",
		"y:Group:system:authenticated", "z:Group:system:serviceaccounts:shop"} {
		add("k8s-rbac-wildcard:crb/"+s, "t")
	}
	add("vpc-open-admin-port:sg-1:22", "Security group sg-1 permits SSH (attached to 1 network interface, 0 with a public IP)")
	add("vpc-open-admin-port:sg-2:22", "Security group sg-2 permits SSH (attached to 1 network interface, 1 with a public IP)")
	for _, p := range groupFindings(list) {
		got := strings.Join(p.objects, "|")
		var want string
		switch p.rule {
		case "k8s-rbac-wildcard":
			want = "crb/w → Group:system:unauthenticated|crb/x → User:system:anonymous|crb/y → Group:system:authenticated|" +
				"crb/z → Group:system:serviceaccounts:shop|crb/a → User:u|crb/b → User:system:serviceaccountant"
		default:
			want = "sg-2:22 (attached to 1 network interface, 1 with a public IP)|sg-1:22 (attached to 1 network interface, 0 with a public IP)"
		}
		if got != want {
			t.Errorf("%s: %s", p.rule, got)
		}
	}
}

func TestScanShowsAdminRouteAndService(t *testing.T) {
	got := groupFindings([]findings.Finding{{Key: "k8s-exposed-admin-ui:ingress:shop/r:shop/grafana", Severity: "high"}})
	if want := []string{"ingress:shop/r → shop/grafana"}; !slices.Equal(got[0].objects, want) {
		t.Fatalf("%q", got[0].objects)
	}
}
