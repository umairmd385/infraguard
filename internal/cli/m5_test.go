//go:build linux && !infraguard_testchecks

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/platform"
)

func TestReportCommandAndAuditHTMLFormat(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(dir, "app")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "repo.yaml")
	if err := os.WriteFile(cfgPath, []byte(`version: 1
project: {name: m5-e2e, environment: test}
scope: {repositories: [./app]}
assessment: {activity: repository, network: offline, modules: [repo-secrets]}
reporting: {output_directory: ./reports, formats: [json, html]}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	e := env(nil)
	// Audit with formats: [json, html] publishes both report.json and report.html.
	code, out, diag := run(e, "audit", "--config", cfgPath)
	if code == 0 || !strings.Contains(out, "report_html ") {
		t.Fatalf("expected report_html line alongside incomplete repo audit: code=%d out=%s diag=%s", code, out, diag)
	}
	var reportJSON, reportHTML string
	_ = filepath.WalkDir(filepath.Join(dir, "reports"), func(p string, d os.DirEntry, werr error) error {
		if werr == nil && !d.IsDir() {
			switch d.Name() {
			case "report.json":
				reportJSON = p
			case "report.html":
				reportHTML = p
			}
		}
		return nil
	})
	if reportJSON == "" || reportHTML == "" {
		t.Fatalf("expected both report.json and report.html, got json=%q html=%q", reportJSON, reportHTML)
	}
	htmlBytes, err := os.ReadFile(reportHTML)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "InfraGuard Assessment Report") || !strings.Contains(string(htmlBytes), "Content-Security-Policy") {
		t.Fatalf("unexpected report.html content: %s", htmlBytes)
	}

	// Standalone `infraguard report --input R --format html` renders report.json cleanly.
	code, out, diag = run(e, "report", "--input", reportJSON, "--format", "html")
	if code != engine.ExitIncomplete || !strings.Contains(out, "InfraGuard Assessment Report") || !strings.Contains(out, "repo.secrets") {
		t.Fatalf("standalone report command failed: code=%d diag=%s", code, diag)
	}
	// Reversed --format=html --input=... flags also work cleanly.
	if c, o, d := run(e, "report", "--format=html", "--input="+reportJSON); c != engine.ExitIncomplete || !strings.Contains(o, "InfraGuard Assessment Report") {
		t.Fatalf("report = flags failed: code=%d diag=%s", c, d)
	}

	// Invalid invocations, missing flags, duplicate flags, malformed JSON, unsupported format, and symlink input refused.
	for _, badArgs := range [][]string{
		{"report"},
		{"report", "--input", reportJSON},
		{"report", "--format", "html"},
		{"report", "--input", reportJSON, "--format", "html", "--output", "x"},
		{"report", "--input", reportJSON, "--input", reportJSON, "--format", "html"},
		{"report", "--input", reportJSON, "--format", "pdf"},
		{"report", "--input", filepath.Join(dir, "missing.json"), "--format", "html"},
	} {
		if c, _, _ := run(e, badArgs...); c != ExitInvalid {
			t.Fatalf("args %v got %d, want %d", badArgs, c, ExitInvalid)
		}
	}
	badJSON := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSON, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := run(e, "report", "--input", badJSON, "--format", "html"); c != ExitInvalid {
		t.Fatalf("malformed json got %d, want %d", c, ExitInvalid)
	}
	sym := filepath.Join(dir, "sym.json")
	if err := os.Symlink(reportJSON, sym); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := run(e, "report", "--input", sym, "--format", "html"); c != ExitInvalid {
		t.Fatalf("symlink input got %d, want %d", c, ExitInvalid)
	}

	// Unsupported host OS returns ExitUnmet (6); stdout write error returns ExitInternal (1).
	unsup := env(nil)
	unsup.System = platform.System{GOOS: "windows", GOARCH: "amd64"}
	if c, _, _ := run(unsup, "report", "--input", reportJSON, "--format", "html"); c != ExitUnmet {
		t.Fatalf("unsupported report platform got %d, want %d", c, ExitUnmet)
	}
	var diagBuf bytes.Buffer
	if c := runReport(reportJSON, "html", errWriter{}, output.New(&diagBuf)); c != ExitInternal {
		t.Fatalf("stdout write failure got %d, want %d", c, ExitInternal)
	}

	// Per-command help works on all commands and rejects unknown topics cleanly.
	if c, o, _ := run(e, "help", "report"); c != ExitOK || !strings.Contains(o, "--format FORMAT") {
		t.Fatalf("help report failed: code=%d out=%s", c, o)
	}
	if c, o, _ := run(e, "report", "--help"); c != ExitOK || !strings.Contains(o, "infraguard report --input FILE --format html") {
		t.Fatalf("report --help failed: code=%d out=%s", c, o)
	}
	if c, _, _ := run(e, "help", "nonexistent"); c != ExitInvalid {
		t.Fatalf("unknown help topic got %d, want %d", c, ExitInvalid)
	}

	// maybeWriteAuditHTML error promotion: 0 becomes 1 when report.html fails, non-zero codes stay preserved.
	repBytes, err := os.ReadFile(reportJSON)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := findings.Decode(repBytes)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-existing report.html triggers O_EXCL failure in safefile.WritePrivateFile.
	var hb, hd bytes.Buffer
	if got := maybeWriteAuditHTML([]string{"json", "html"}, filepath.Join(dir, "reports"), rep.RunID, &rep, output.New(&hb), func(string, ...any) {}, ExitOK); got != ExitInternal {
		t.Fatalf("existing report.html from ExitOK got %d, want %d", got, ExitInternal)
	}
	if got := maybeWriteAuditHTML([]string{"json", "html"}, filepath.Join(dir, "reports"), rep.RunID, &rep, output.New(&hb), func(string, ...any) {}, engine.ExitIncomplete); got != engine.ExitIncomplete {
		t.Fatalf("existing report.html from ExitIncomplete got %d, want %d (must keep non-zero)", got, engine.ExitIncomplete)
	}
	_ = hd
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
