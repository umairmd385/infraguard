//go:build linux && !infraguard_testchecks

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
)

const gateSnapshot = `{"sysctl":{"kptr_restrict":2,"suid_dumpable":0}}`

// gateRun audits a host snapshot without an SSH section, so one check is UNKNOWN.
func gateRun(t *testing.T) (dir, reportPath string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"host.json": gateSnapshot, "host.yaml": `version: 1
project: {name: gates, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [host-sysctl, host-ssh]}
infra: {snapshot_file: host.json}
reporting: {output_directory: ./reports, formats: [json]}
`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, out, errs := run(env(nil), "audit", "--config", filepath.Join(dir, "host.yaml"))
	m, err := filepath.Glob(filepath.Join(dir, "reports", "*", "report.json"))
	if err != nil || len(m) != 1 {
		t.Fatalf("no report: %v %s %s", err, out, errs)
	}
	return dir, m[0]
}

func gateDecode(t *testing.T, path string) findings.Report {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := findings.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// forge removes every check that did not conclude and claims a clean run.
func forge(t *testing.T, rep findings.Report) findings.Report {
	t.Helper()
	var kept []findings.Check
	for _, c := range rep.Checks {
		if c.State == findings.Pass {
			kept = append(kept, c)
		}
	}
	if len(kept) == 0 || len(kept) == len(rep.Checks) {
		t.Fatalf("fixture: %+v", rep.Checks)
	}
	rep.Checks, rep.Execution, rep.Outcome = kept, "complete", "no_findings"
	rep.Coverage = findings.Coverage{Status: "sufficient", Conclusive: len(kept), Applicable: len(kept), Ratio: 1}
	return rep
}

func TestG2EditedReportInRunFolderIsRefused(t *testing.T) {
	_, path := gateRun(t)
	writeReportFixture(t, path, forge(t, gateDecode(t, path)))
	for _, args := range [][]string{
		{"report", "--input", path, "--format", "html"},
		{"report", "--input", path, "--format", "sarif"},
		{"correlate", "--reports", path},
		{"diff", "--previous", path, "--current", path},
	} {
		if code, _, errs := run(env(nil), args...); code != ExitInvalid || !strings.Contains(errs, "does not verify") {
			t.Errorf("%v: exit %d, stderr %q", args[0:1], code, errs)
		}
	}
	code, out, _ := run(env(nil), "history", "--dir", filepath.Dir(filepath.Dir(path)))
	if code != engine.ExitIncomplete || !strings.Contains(out, "UNVERIFIED") {
		t.Errorf("history: exit %d, %s", code, out)
	}
}

func TestG2CopiedReportIsLabelledUnverified(t *testing.T) {
	_, path := gateRun(t)
	cp := file(t, "")
	writeReportFixture(t, cp, forge(t, gateDecode(t, path)))
	for _, args := range [][]string{
		{"report", "--input", cp, "--format", "html"},
		{"report", "--input", cp, "--format", "sarif"},
		{"correlate", "--reports", cp},
		{"correlate", "--reports", cp, "--format", "json"},
		{"diff", "--previous", cp, "--current", cp},
		{"diff", "--previous", cp, "--current", cp, "--format", "json"},
		{"diff", "--previous", cp, "--current", cp, "--format", "html"},
	} {
		code, out, errs := run(env(nil), args...)
		if code != ExitOK || !strings.Contains(strings.ReplaceAll(strings.ToLower(out), "_", " "), "unverified input") || !strings.Contains(errs, "unverified input") {
			t.Errorf("%v: exit %d, unverified in stdout=%t, stderr %q", args, code, strings.Contains(strings.ToLower(out), "unverified input"), errs)
		}
	}
	// The untouched report of a run folder carries no such label.
	_, out, errs := run(env(nil), "correlate", "--reports", path)
	if strings.Contains(strings.ToLower(out+errs), "unverified input") {
		t.Errorf("verified run labelled unverified: %s %s", out, errs)
	}
}

func TestG3IncompleteInputsAreSaid(t *testing.T) {
	_, path := gateRun(t)
	if rep := gateDecode(t, path); rep.Execution == "complete" && rep.Coverage.Status == "sufficient" {
		t.Fatalf("fixture is complete: %+v", rep)
	}
	for _, format := range []string{"text", "json"} {
		code, out, _ := run(env(nil), "correlate", "--reports", path, "--format", format)
		if code != engine.ExitIncomplete || !strings.Contains(strings.ToLower(out), "incomplete") {
			t.Errorf("correlate %s: exit %d, %s", format, code, out)
		}
	}
	if code, _, errs := run(env(nil), "report", "--input", path, "--format", "html"); code != engine.ExitIncomplete || !strings.Contains(errs, "incomplete") {
		t.Errorf("report html: exit %d, %q", code, errs)
	}
}

func TestG5ReportRecordsSnapshotDigest(t *testing.T) {
	_, path := gateRun(t)
	sum := sha256.Sum256([]byte(gateSnapshot))
	if got := gateDecode(t, path).Digests["snapshot"]; got != hex.EncodeToString(sum[:]) {
		t.Errorf("snapshot digest %q", got)
	}
}

// gatePanic runs an audit in which the named check panics.
func gatePanic(t *testing.T, id string, args ...string) {
	t.Helper()
	old := inCheck
	t.Cleanup(func() { inCheck = old })
	inCheck = func(at string) {
		if at == id {
			panic("boom SECRET")
		}
	}
	code, out, errs := run(env(nil), args...)
	if code != ExitInternal || !strings.Contains(out, "execution: aborted") || !strings.Contains(out, "panic") || strings.Contains(out+errs, "SECRET") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(args[len(args)-1]), "reports*", "*", "report.json"))
	var found bool
	for _, p := range m {
		rep := gateDecode(t, p)
		for _, c := range rep.Checks {
			if c.ID == id && rep.Execution == "aborted" {
				found = c.State == findings.Error && c.Reason == "panic"
			}
		}
	}
	if !found {
		t.Fatalf("no aborted report with the panicked check: %v", m)
	}
}

func TestG4PanicInInfraCheck(t *testing.T) {
	dir, _ := gateRun(t)
	if err := os.RemoveAll(filepath.Join(dir, "reports")); err != nil {
		t.Fatal(err)
	}
	gatePanic(t, "host.sysctl", "audit", "--config", filepath.Join(dir, "host.yaml"))
}

func TestG4PanicInRepositoryCheck(t *testing.T) {
	p := file(t, `version: 1
project: {name: hist, environment: test}
scope: {repositories: [./repo]}
assessment: {activity: repository, network: offline, modules: [repo-secrets]}
reporting: {output_directory: ./reports, formats: [json]}
`)
	if err := os.Mkdir(filepath.Join(filepath.Dir(p), "repo"), 0o700); err != nil {
		t.Fatal(err)
	}
	gatePanic(t, "repo.secrets", "audit", "--config", p)
}

func TestG4PanicInPassiveCheck(t *testing.T) {
	p, _ := writePassiveTestConfig(t, `version: 1
project: {name: passive, environment: test}
scope: {domains: [example.com]}
assessment: {activity: passive, network: provider, modules: [discovery]}
passive: {providers: [shodan]}
reporting: {output_directory: ./reports, formats: [json]}
`)
	gatePanic(t, "discovery.shodan", "audit", "--config", p)
}
