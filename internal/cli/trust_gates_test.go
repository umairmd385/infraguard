//go:build linux && !infraguard_testchecks

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/history"
	"github.com/umairmd385/infraguard/internal/scan"
)

const gateSnapshot = `{"sysctl":{"kptr_restrict":2,"suid_dumpable":0}}`

// gateRun audits a host snapshot without an SSH section, so one check is UNKNOWN.
func gateRun(t *testing.T) (dir, reportPath string) {
	t.Helper()
	return gateRunOn(t, gateSnapshot, "host-sysctl, host-ssh")
}

func gateRunOn(t *testing.T, snapshot, modules string) (dir, reportPath string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"host.json": snapshot, "host.yaml": `version: 1
project: {name: gates, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [` + modules + `]}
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

func TestSnapshotCopyIsKeptAndChecked(t *testing.T) {
	_, path := gateRun(t)
	kept := filepath.Join(filepath.Dir(path), "input-snapshot.json")
	if b, err := os.ReadFile(kept); err != nil || string(b) != gateSnapshot {
		t.Fatalf("%v %q", err, b)
	}
	html := func() (int, string) {
		code, _, errs := run(env(nil), "report", "--input", path, "--format", "html")
		return code, errs
	}
	if code, errs := html(); code == ExitInvalid {
		t.Fatalf("untouched run: exit %d, %s", code, errs)
	}
	if err := os.WriteFile(kept, []byte(strings.Replace(gateSnapshot, "2", "1", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, errs := html(); code != ExitInvalid || !strings.Contains(errs, "does not verify") {
		t.Errorf("report: exit %d, %q", code, errs)
	}
	if _, out, _ := run(env(nil), "history", "--dir", filepath.Dir(filepath.Dir(path))); !strings.Contains(out, "UNVERIFIED") {
		t.Errorf("history: %s", out)
	}
}

// gateRerun audits the gateRun folder again, with the given snapshot, any more
// infra settings, and calling
// started, if any, once the run folder exists and before any check. It returns
// the exit code, the report and the run folder.
func gateRerun(t *testing.T, snapshot, infra string, started func(runDir string), e Env) (int, findings.Report, string) {
	t.Helper()
	dir, _ := gateRun(t)
	reports := filepath.Join(dir, "reports")
	if err := os.RemoveAll(reports); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host.json"), []byte(snapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "host.yaml")
	body, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(strings.Replace(string(body), "host.json", "host.json"+infra, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	folder := func() string {
		m, _ := filepath.Glob(filepath.Join(reports, "*"))
		if len(m) != 1 {
			t.Fatalf("run folders: %v", m)
		}
		return m[0]
	}
	var out strings.Builder
	errs := writerFunc(func(p []byte) (int, error) {
		if started != nil && strings.Contains(string(p), "audit started") {
			started(folder())
		}
		return len(p), nil
	})
	code := Run([]string{"audit", "--config", config}, &out, errs, e)
	return code, gateDecode(t, filepath.Join(folder(), "report.json")), folder()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// allChecks says whether every check ended as an ERROR with this reason.
func allChecks(rep findings.Report, reason string) bool {
	for _, c := range rep.Checks {
		if c.State != findings.Error || c.Reason != reason {
			return false
		}
	}
	return len(rep.Checks) > 0
}

func TestUnparsedSnapshotIsNotCopied(t *testing.T) {
	_, rep, folder := gateRerun(t, "aws_secret_access_key = x", "", nil, env(nil))
	if !allChecks(rep, "snapshot_invalid") || rep.Digests["snapshot"] == "" {
		t.Errorf("%+v %v", rep.Checks, rep.Digests)
	}
	if _, err := os.Lstat(filepath.Join(folder, "input-snapshot.json")); !os.IsNotExist(err) {
		t.Errorf("copy of an unparsed snapshot: %v", err)
	}
}

// A snapshot that parses is what the run read, even when it is too old to judge.
func TestStaleSnapshotIsCopied(t *testing.T) {
	stale := `{"metadata":{"exported_at":"2001-01-01T00:00:00Z"},"sysctl":{"kptr_restrict":2}}`
	_, rep, folder := gateRerun(t, stale, ", max_snapshot_age: 24h", nil, env(nil))
	if len(rep.Checks) == 0 || rep.Checks[0].Reason != "snapshot_stale" {
		t.Errorf("%+v", rep.Checks)
	}
	if b, err := os.ReadFile(filepath.Join(folder, "input-snapshot.json")); err != nil || string(b) != stale {
		t.Errorf("%v %q", err, b)
	}
}

func TestSnapshotThatCannotBeKeptIsNotJudged(t *testing.T) {
	code, rep, _ := gateRerun(t, gateSnapshot, "", func(folder string) {
		if err := os.WriteFile(filepath.Join(folder, "input-snapshot.json"), []byte("planted"), 0o600); err != nil {
			t.Error(err)
		}
	}, env(nil))
	if code != ExitInternal || rep.Execution != "aborted" || !allChecks(rep, "snapshot_copy_failed") {
		t.Errorf("exit %d, %s, %+v", code, rep.Execution, rep.Checks)
	}
}

// A run cancelled before its snapshot is kept was cancelled; nothing failed.
func TestCancelledBeforeTheSnapshotIsKept(t *testing.T) {
	signals := make(chan os.Signal)
	e := env(nil)
	e.Signals = func() (<-chan os.Signal, func()) { return signals, func() {} }
	code, rep, folder := gateRerun(t, gateSnapshot, "", func(string) {
		signals <- syscall.SIGINT
		time.Sleep(200 * time.Millisecond) // it cancels at once, then waits for this writer
	}, e)
	if code != engine.ExitIncomplete || rep.Execution != "aborted" || !allChecks(rep, "cancelled") {
		t.Errorf("exit %d, %s, %+v", code, rep.Execution, rep.Checks)
	}
	if _, err := os.Lstat(filepath.Join(folder, "input-snapshot.json")); !os.IsNotExist(err) {
		t.Errorf("copy after cancellation: %v", err)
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

func TestSnapshotFindingsCarryEvidenceEndToEnd(t *testing.T) {
	_, path := gateRunOn(t, `{"sysctl":{"kptr_restrict":0,"suid_dumpable":0}}`, "host-sysctl")
	rep := gateDecode(t, path)
	if rep.SchemaVersion != findings.SchemaVersion || len(rep.Findings) != 1 || len(rep.Findings[0].Evidence) != 1 {
		t.Fatalf("schema %s, findings %+v", rep.SchemaVersion, rep.Findings)
	}
	data := rep.Findings[0].Evidence[0].Data
	if data["pointer"] != "/sysctl" || data["input"] != rep.Digests["snapshot"] {
		t.Errorf("evidence %v, snapshot digest %q", data, rep.Digests["snapshot"])
	}
}

// Evidence must not push findings over a limit of the run or the report.
func TestFindingLimitPublishesWithEvidence(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"containers":[`)
	for i := range findings.MaxFindings {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"c%04d","privileged":true}`, i)
	}
	b.WriteString(`]}`)
	_, path := gateRunOn(t, b.String(), "docker-daemon")
	rep := gateDecode(t, path)
	if len(rep.Findings) != findings.MaxFindings || rep.Omitted.Findings != 0 || rep.Omitted.Evidence != 0 {
		t.Fatalf("%d findings, omitted %+v", len(rep.Findings), rep.Omitted)
	}
	for _, f := range rep.Findings {
		if len(f.Evidence) != 1 {
			t.Fatalf("%s: %d evidence items", f.Title, len(f.Evidence))
		}
	}
}

// Large evidence is left out of findings, never the findings themselves, and the
// report that says so is published, valid and comparable.
func TestLargeEvidenceCostsNoFinding(t *testing.T) {
	const n = 800
	// Every listener's finding shows its Gateway and seven routes, all cut to 8 KiB.
	var listeners, routes []string
	for i := range n {
		listeners = append(listeners, fmt.Sprintf(`{"name":"listener-%04d","protocol":"HTTP","port":80}`, i))
	}
	parents := strings.Repeat(`{"name":"some-other-gateway"},`, 600) + `{"name":"g"}`
	for i := range 7 {
		routes = append(routes, fmt.Sprintf(`{"namespace":"a","name":"r%d","parents":[%s]}`, i, parents))
	}
	body := fmt.Sprintf(`{"metadata":{"target":"c1","exported_at":"%s"},"gateways":[{"namespace":"a","name":"g","listeners":[%s]}],"http_routes":[%s]}`,
		time.Now().UTC().Format(time.RFC3339), strings.Join(listeners, ","), strings.Join(routes, ","))
	code, path := auditK8s(t, body, "k8s-network")
	rep := gateDecode(t, path)
	without := 0
	for _, f := range rep.Findings {
		if len(f.Evidence) == 0 {
			without++
		} else if len(f.Evidence) != 8 {
			t.Fatalf("%s: %d items: evidence is left out whole", f.Title, len(f.Evidence))
		}
	}
	if len(rep.Findings) != n || rep.Omitted.Findings != 0 || without == 0 || rep.Omitted.Evidence != 8*without {
		t.Fatalf("%d findings, %d without evidence, omitted %+v", len(rep.Findings), without, rep.Omitted)
	}
	// Incomplete, not an internal error: nothing failed to be captured.
	if rep.Execution != "incomplete" || rep.Outcome != "findings" || code != engine.ExitFindings && code != engine.ExitIncomplete {
		t.Errorf("exit %d, %s, %s", code, rep.Execution, rep.Outcome)
	}
	r, err := scan.Judge(scan.K8s, []byte(body))
	if err != nil || r.Internal || len(r.Findings) != n || r.Omitted.Evidence != rep.Omitted.Evidence {
		t.Errorf("scan: %v, internal %v, %d findings, omitted %+v", err, r.Internal, len(r.Findings), r.Omitted)
	}
	again := rep
	again.RunID = strings.Repeat("a", 32)
	c, err := history.Compare(rep, again)
	if err != nil || c.Summary.New != 0 || c.Summary.Fixed != 0 || c.Summary.Indeterminate != 0 || c.Summary.Regression {
		t.Errorf("diff: %v %+v", err, c.Summary)
	}
}
