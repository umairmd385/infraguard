//go:build linux && !infraguard_testchecks

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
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
		{"scan", "host"},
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
