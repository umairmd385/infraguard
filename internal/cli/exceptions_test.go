//go:build linux && !infraguard_testchecks

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/store"
)

const exceptionDocument = "approved\n"

// writeExceptions accepts each finding, as EX-1, EX-2 and so on, until end.
func writeExceptions(t *testing.T, dir, activity string, end time.Time, list ...findings.Finding) {
	t.Helper()
	stamp := func(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05Z") }
	var b strings.Builder
	b.WriteString("version: 1\nexceptions:\n")
	for i, f := range list {
		fmt.Fprintf(&b, `  - id: EX-%d
    fingerprint: %q
    activity: %s
    check_id: %s
    asset_kind: %s
    asset: %q
    stable_key: %q
    max_severity: critical
    not_before: %s
    not_after: %s
    reason: "known"
    approved_by: "A. Person, lead"
    reference: "TICKET-1"
    document: approval.txt
    document_sha256: %q
`, i+1, f.Fingerprint, activity, f.CheckID, f.Asset.Kind, f.Asset.Name, f.Key,
			stamp(time.Now().Add(-time.Hour)), stamp(end), sha(exceptionDocument))
	}
	for name, body := range map[string]string{"exceptions.yaml": b.String(), "approval.txt": exceptionDocument} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func inspect(t *testing.T, out string) *findings.Report {
	t.Helper()
	run := filepath.Dir(extractReportPath(t, out))
	got, err := store.Inspect(filepath.Dir(run), filepath.Base(run))
	if err != nil || !got.Published {
		t.Fatalf("%v %+v", err, got)
	}
	return got.Report
}

func contains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
}

func TestAuditWithExceptions(t *testing.T) {
	const body = `version: 1
project: {name: host-posture, environment: production}
scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
infra: {snapshot_file: host.json}
reporting: {output_directory: ./reports}
`
	plain := file(t, body)
	dir := filepath.Dir(plain)
	if err := os.WriteFile(filepath.Join(dir, "host.json"), []byte(`{
  "containers": [],
  "docker_daemon": {"unencrypted_tcp": true, "icc_enabled": false, "no_new_privileges": false},
  "sysctl": {"kptr_restrict": 0, "suid_dumpable": 0},
  "ssh": {"permit_root_login": true, "password_authentication": false}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "excepted.yaml")
	if err := os.WriteFile(config, []byte(body+"policy: {exceptions_file: exceptions.yaml}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errs := run(env(nil), "audit", "--config", plain)
	if strings.Contains(errs, store.ErrFilesystem.Error()) {
		t.Skip("no qualified filesystem here")
	}
	if code != engine.ExitFindings {
		t.Fatalf("without exceptions: exit %d\n%s%s", code, out, errs)
	}
	contains(t, out, "accepted: 0")
	found := inspect(t, out).Findings
	n := len(found)
	far := time.Now().Add(60 * 24 * time.Hour)

	// Every finding accepted: the gate passes and nothing is hidden.
	writeExceptions(t, dir, "host", far, found...)
	code, out, errs = run(env(nil), "audit", "--config", config)
	if code != ExitOK {
		t.Fatalf("all accepted: exit %d\n%s%s", code, out, errs)
	}
	contains(t, out, fmt.Sprintf("findings: %d,", n), fmt.Sprintf("accepted: %d", n), "outcome: findings")
	if strings.Contains(out, "warning:") || strings.Contains(out, "was not applied") {
		t.Errorf("unexpected warning:\n%s", out)
	}
	rep := inspect(t, out)
	if rep.Outcome != "findings" || len(rep.Findings) != n || rep.Digests["exceptions"] == "" {
		t.Errorf("outcome %s, %d findings, digests %v", rep.Outcome, len(rep.Findings), rep.Digests)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(extractReportPath(t, out)), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ledger := string(raw)
	if got := strings.Count(ledger, `"type":"exception"`); got != n {
		t.Errorf("%d exception records, want %d", got, n)
	}
	for i, f := range found {
		contains(t, ledger, fmt.Sprintf(`"exception_id":"EX-%d"`, i+1), `"fingerprint":"`+f.Fingerprint+`"`)
	}
	contains(t, ledger, `"document_sha256":"`+sha(exceptionDocument)+`"`,
		`"not_after":"`+far.UTC().Format("2006-01-02T15:04:05Z")+`"`)

	// The switch applies none of them, wherever it stands.
	for _, args := range [][]string{
		{"audit", "--config", config, "--no-exceptions"},
		{"audit", "--no-exceptions", "--config=" + config},
	} {
		code, out, errs = run(env(nil), args...)
		if code != engine.ExitFindings {
			t.Fatalf("%v: exit %d\n%s%s", args, code, out, errs)
		}
		contains(t, out, "accepted: 0")
		contains(t, errs, "exceptions: not applied")
		for _, f := range inspect(t, out).Findings {
			if f.Acceptance != nil {
				t.Errorf("%v: accepted %s", args, f.Key)
			}
		}
	}

	// One finding left out still fails.
	writeExceptions(t, dir, "host", far, found[1:]...)
	code, out, _ = run(env(nil), "audit", "--config", config)
	if code != engine.ExitFindings {
		t.Errorf("one unaccepted: exit %d\n%s", code, out)
	}
	contains(t, out, fmt.Sprintf("accepted: %d", n-1))

	// An entry that matches nothing is named, and is not an error.
	stray := found[0]
	stray.Key = "no-such-problem"
	stray.Fingerprint = findings.Fingerprint(stray.CheckID, stray.Asset.Kind, stray.Asset.Name, stray.Key)
	soon := time.Now().Add(3 * 24 * time.Hour)
	writeExceptions(t, dir, "host", soon, append(append([]findings.Finding{}, found...), stray)...)
	code, out, _ = run(env(nil), "audit", "--config", config)
	if code != ExitOK {
		t.Errorf("with a stray entry: exit %d\n%s", code, out)
	}
	expiring := "warning: exception EX-1 expires " + soon.UTC().Format("2006-01-02T15:04:05Z")
	contains(t, out, fmt.Sprintf("exception EX-%d was not applied to any finding", n+1), expiring)

	// The offline commands say what is about to lapse, and plan names the file.
	for _, name := range []string{"validate", "plan"} {
		code, out, errs = run(env(nil), name, "--config", config)
		if code != ExitOK {
			t.Errorf("%s: exit %d %s", name, code, errs)
		}
		contains(t, out, expiring)
		if name == "plan" {
			contains(t, out, "digest exceptions ")
		}
	}

	// The file is validated even when it is not applied.
	if err := os.WriteFile(filepath.Join(dir, "approval.txt"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ = run(env(nil), "audit", "--config", config, "--no-exceptions"); code != ExitUnauthorized || out != "" {
		t.Errorf("bad document: exit %d\n%s", code, out)
	}
}

func TestNoExceptionsIsForAuditOnly(t *testing.T) {
	for _, args := range [][]string{
		{"validate", "--config", "x", "--no-exceptions"},
		{"plan", "--config", "x", "--no-exceptions"},
		{"audit", "--no-exceptions"},
		{"audit", "--config", "--no-exceptions"},
		{"audit", "--config", "x", "--no-exceptions", "--no-exceptions"},
	} {
		if _, ok := parse(args); ok {
			t.Errorf("%v: accepted", args)
		}
	}
	if c, ok := parse([]string{"audit", "--config", "x"}); !ok || c.noExceptions {
		t.Errorf("plain audit: %+v %v", c, ok)
	}
}

// The supervised checks honour exceptions too, and one that cannot be put on
// record leaves only an aborted report.
func TestSupervisedAuditWithExceptions(t *testing.T) {
	f, err := findings.New(findings.Input{
		CheckID: "dns.resolution", CheckVersion: "1",
		Asset: findings.Asset{Kind: "domain", Name: "example.com"},
		Key:   "k", State: findings.Fail, Severity: "high", Confidence: "high",
		Title: "finding", Remediation: findings.Remediation{General: "fix"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		revoke    bool
		code      int
		execution string
	}{
		"recorded":   {false, ExitOK, "complete"},
		"unrecorded": {true, engine.ExitIncomplete, "aborted"},
	} {
		t.Run(name, func(t *testing.T) {
			config := file(t, strings.Replace(valid, "[dns, tls]", "[dns]", 1)+
				"dns: {resolver: \"192.0.2.1:53\"}\npolicy: {exceptions_file: exceptions.yaml}\n")
			writeExceptions(t, filepath.Dir(config), "baseline", time.Now().Add(60*24*time.Hour), f)
			useChecks(t, passes)
			checksFor = func(s *engine.Supervisor, plan []planner.Check) {
				s.Checks = map[string]engine.Check{}
				for _, p := range plan {
					s.Checks[p.ID] = stub(passes)
				}
				s.Checks[f.CheckID] = stub(func(context.Context) (engine.Result, error) {
					return engine.Result{State: findings.Fail, Findings: []findings.Finding{f}}, nil
				})
			}
			if c.revoke {
				during = func(stage string, r *authz.Run) {
					if stage == "before-publish" {
						r.Cancel()
					}
				}
			}
			code, out, errs := run(env(nil), "audit", "--config", config)
			rep := stored(t, config, errs)
			if code != c.code || rep.Execution != c.execution {
				t.Fatalf("exit %d, %s\n%s%s", code, rep.Execution, out, errs)
			}
			contains(t, out, "accepted: 1")
			if c.revoke {
				contains(t, errs, "exceptions could not be recorded")
			}
		})
	}
}
