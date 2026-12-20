//go:build linux && !infraguard_testchecks

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/platform"
)

func writeReportFixture(t *testing.T, path string, rep findings.Report) {
	t.Helper()
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeCLIReport(t *testing.T, runByte string, when time.Time, execution, outcome, schema string, checks []findings.Check, finds []findings.Finding) findings.Report {
	t.Helper()
	conclusive, applicable := 0, 0
	for _, c := range checks {
		if c.State == findings.NotApplicable {
			continue
		}
		applicable++
		if (c.State == findings.Pass || c.State == findings.Fail || c.State == findings.Warning) &&
			(c.Completeness == "" || c.Completeness == findings.Complete) {
			conclusive++
		}
	}
	ratio := 0.0
	if applicable > 0 {
		ratio = float64(conclusive) / float64(applicable)
	}
	status := "sufficient"
	if applicable == 0 || ratio < 0.8 {
		status = "insufficient"
	}
	return findings.Report{
		SchemaVersion:    schema,
		ToolVersion:      "dev",
		RunID:            strings.Repeat(runByte, 16),
		Activity:         "baseline",
		Network:          "public",
		TrustStore:       "debian-ca-certificates",
		TrustStoreSHA256: strings.Repeat("1", 64),
		Modules:          []string{"tls"},
		NotAssessed:      []string{"dns", "email", "http"},
		Digests:          map[string]string{"config": strings.Repeat("0", 64)},
		Policy:           findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:            when,
		End:              when.Add(time.Second),
		Execution:        execution,
		Outcome:          outcome,
		Coverage:         findings.Coverage{Status: status, Conclusive: conclusive, Applicable: applicable, Ratio: ratio},
		Checks:           checks,
		Findings:         finds,
	}
}

func TestDiffAndHistoryEndToEnd(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	passC := findings.Check{ID: "tls.protocols", Version: "1", Target: "app.example.com", State: findings.Pass,
		Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
		Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}}
	failC := passC
	failC.State = findings.Fail

	f1, err := findings.New(findings.Input{
		CheckID: "tls.protocols", CheckVersion: "1", Key: "tls10-accepted",
		Asset: findings.Asset{Kind: "domain", Name: "app.example.com"}, State: findings.Fail,
		Severity: "high", Confidence: "high", Title: "TLS 1.0 accepted",
		Impact: "Weak TLS.", Verification: "Re-run.", Remediation: findings.Remediation{General: "Disable TLS 1.0."},
	})
	if err != nil {
		t.Fatal(err)
	}

	prevPath := filepath.Join(dir, "prev.json")
	fixedPath := filepath.Join(dir, "fixed.json")
	incPath := filepath.Join(dir, "incomplete.json")
	regPath := filepath.Join(dir, "regressed.json")
	downPath := filepath.Join(dir, "downgrade.json")

	writeReportFixture(t, prevPath, makeCLIReport(t, "aa", t0, "complete", "findings", findings.SchemaVersion, []findings.Check{failC}, []findings.Finding{f1}))
	writeReportFixture(t, fixedPath, makeCLIReport(t, "bb", t0.Add(time.Hour), "complete", "no_findings", findings.SchemaVersion, []findings.Check{passC}, nil))
	writeReportFixture(t, incPath, makeCLIReport(t, "cc", t0.Add(time.Hour), "incomplete", "undetermined", findings.SchemaVersion,
		[]findings.Check{{ID: "tls.protocols", Version: "1", Target: "app.example.com", State: findings.Skipped, Reason: "timeout"}}, nil))

	f2, err := findings.New(findings.Input{
		CheckID: "tls.protocols", CheckVersion: "1", Key: "tls11-accepted",
		Asset: findings.Asset{Kind: "domain", Name: "app.example.com"}, State: findings.Fail,
		Severity: "medium", Confidence: "high", Title: "TLS 1.1 accepted",
		Impact: "Weak TLS 1.1.", Verification: "Re-run.", Remediation: findings.Remediation{General: "Disable TLS 1.1."},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeReportFixture(t, regPath, makeCLIReport(t, "dd", t0.Add(time.Hour), "complete", "findings", findings.SchemaVersion, []findings.Check{failC}, []findings.Finding{f1, f2}))

	downC := findings.Check{ID: "tls.protocols", Version: "1", Target: "app.example.com", State: findings.Pass}
	writeReportFixture(t, downPath, makeCLIReport(t, "ee", t0.Add(time.Hour), "complete", "no_findings", "1.1", []findings.Check{downC}, nil))

	e := env(nil)
	// 1. Complete fixed run -> ExitOK (0), fixed=1.
	if c, out, d := run(e, "diff", "--previous", prevPath, "--current", fixedPath); c != ExitOK || !strings.Contains(out, "fixed=1 indeterminate=0") {
		t.Fatalf("clean fixed diff got code=%d out=%s diag=%s", c, out, d)
	}
	// 2. Incomplete current run -> ExitIncomplete (4), fixed=0 indeterminate=1.
	if c, out, d := run(e, "diff", "--previous", prevPath, "--current", incPath); c != engine.ExitIncomplete || !strings.Contains(out, "fixed=0 indeterminate=1") {
		t.Fatalf("incomplete diff got code=%d out=%s diag=%s", c, out, d)
	}
	// 3. New regression -> ExitFindings (5), JSON and HTML outputs work.
	if c, out, d := run(e, "diff", "--previous="+prevPath, "--current="+regPath, "--format=json"); c != engine.ExitFindings || !strings.Contains(out, `"regression": true`) {
		t.Fatalf("regression json diff got code=%d out=%s diag=%s", c, out, d)
	}
	if c, out, d := run(e, "diff", "--previous", prevPath, "--current", regPath, "--format", "html"); c != engine.ExitFindings || !strings.Contains(out, "InfraGuard Historical Diff") {
		t.Fatalf("regression html diff got code=%d out=%s diag=%s", c, out, d)
	}
	// 4. Schema downgrade refused -> ExitInvalid (2).
	if c, _, d := run(e, "diff", "--previous", prevPath, "--current", downPath); c != ExitInvalid || !strings.Contains(d, "downgrade") {
		t.Fatalf("downgrade diff got code=%d diag=%s", c, d)
	}

	// 5. History listing after repository audit run.
	repoDir := filepath.Join(dir, "repo")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "repo.yaml")
	if err := os.WriteFile(cfgPath, []byte(`version: 1
project: {name: hist, environment: test}
scope: {repositories: [./repo]}
assessment: {activity: repository, network: offline, modules: [repo-secrets]}
reporting: {output_directory: ./reports, formats: [json]}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	auditCode, _, _ := run(e, "audit", "--config", cfgPath)
	if auditCode != engine.ExitIncomplete {
		t.Fatalf("repo audit got %d, want %d", auditCode, engine.ExitIncomplete)
	}
	if c, out, d := run(e, "history", "--dir", filepath.Join(dir, "reports")); c != ExitOK || !strings.Contains(out, "runs: 1") {
		t.Fatalf("history text got code=%d out=%s diag=%s", c, out, d)
	}
	if c, out, d := run(e, "history", "--dir="+filepath.Join(dir, "reports"), "--format=json"); c != ExitOK || !strings.Contains(out, `"published": true`) {
		t.Fatalf("history json got code=%d out=%s diag=%s", c, out, d)
	}

	// 6. Platform gate, help commands, bad flags, and symlink refusal.
	unsup := env(nil)
	unsup.System = platform.System{GOOS: "darwin", GOARCH: "arm64"}
	if c, _, _ := run(unsup, "diff", "--previous", prevPath, "--current", fixedPath); c != ExitUnmet {
		t.Fatalf("unsupported diff got %d, want %d", c, ExitUnmet)
	}
	if c, _, _ := run(unsup, "history", "--dir", dir); c != ExitUnmet {
		t.Fatalf("unsupported history got %d, want %d", c, ExitUnmet)
	}
	for _, bad := range [][]string{
		{"diff", "--previous", prevPath},
		{"diff", "--previous", prevPath, "--previous", prevPath, "--current", fixedPath},
		{"diff", "--previous", prevPath, "--current", fixedPath, "--format", "xml"},
		{"history"},
		{"history", "--dir", dir, "--format", "html"},
	} {
		if c, _, _ := run(e, bad...); c != ExitInvalid {
			t.Fatalf("bad args %v got %d, want %d", bad, c, ExitInvalid)
		}
	}
	symCurr := filepath.Join(dir, "sym.json")
	if err := os.Symlink(fixedPath, symCurr); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := run(e, "diff", "--previous", prevPath, "--current", symCurr); c != ExitInvalid {
		t.Fatalf("symlink --current got %d, want %d", c, ExitInvalid)
	}
	symDir := filepath.Join(dir, "symdir")
	if err := os.Symlink(filepath.Join(dir, "reports"), symDir); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := run(e, "history", "--dir", symDir); c != ExitInvalid {
		t.Fatalf("symlink --dir got %d, want %d", c, ExitInvalid)
	}
	if c, out, _ := run(e, "help", "diff"); c != ExitOK || !strings.Contains(out, "--previous FILE") {
		t.Fatalf("help diff failed: %d %s", c, out)
	}
	if c, out, _ := run(e, "history", "--help"); c != ExitOK || !strings.Contains(out, "--dir DIR") {
		t.Fatalf("history --help failed: %d %s", c, out)
	}
}
