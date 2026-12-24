//go:build linux

// The audit command as shipped and as built with test checks. Neither sends
// anything: the test checks never use their handles.
package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/store"
)

const auditable = `version: 1
project: {name: example-audit, environment: production}
scope: {domains: [example.com]}
assessment: {activity: baseline, network: public, modules: [dns]}
dns: {resolver: "192.0.2.1:53"}
`

func configDir(t *testing.T, body string) (config, reports string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err == nil {
		err = os.Chmod(dir, 0o700)
	}
	config = filepath.Join(dir, "c.yaml")
	if err == nil {
		err = os.WriteFile(config, []byte(body), 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	return config, filepath.Join(dir, "reports")
}

// published returns the one run's verified result, or nil without a report.
func published(t *testing.T, reports string) *store.Result {
	t.Helper()
	runs, err := os.ReadDir(reports)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	if _, err := os.Stat(filepath.Join(reports, runs[0].Name(), "report.json")); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	got, err := store.Inspect(reports, runs[0].Name())
	if err != nil || !got.Published {
		t.Fatalf("report does not verify: %v %s", err, got.Reason)
	}
	return &got
}

func needsStorage(t *testing.T, out string) {
	t.Helper()
	if strings.Contains(out, store.ErrFilesystem.Error()) {
		t.Skip("no qualified filesystem here")
	}
}

func TestShippedAuditExecutesWiredChecksAndIgnoresFixtureEnv(t *testing.T) {
	config, reports := configDir(t, auditable)
	code, out := runBinary(t, []string{}, "audit", "--config", config)
	needsStorage(t, out)
	// 7: every check ran but too few were conclusive, as behind a resolver that
	// answers without answering.
	if code != 1 && code != 4 && code != 5 && code != 7 {
		t.Fatalf("unexpected exit %d: %s", code, out)
	}
	for _, want := range []string{"report digest"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, "SKIPPED not_implemented") {
		t.Errorf("wired DNS checks should execute rather than skip not_implemented: %s", out)
	}
	got := published(t, reports)
	if got == nil || got.Report.Resolver != "192.0.2.1:53" {
		t.Fatalf("%+v", got)
	}
	// Test check fixture env cannot inject synthetic passing stubs in the shipped build.
	config, _ = configDir(t, auditable)
	if code, out := runBinary(t, []string{"INFRAGUARD_TEST_CHECK=pass"}, "audit", "--config", config); code == 0 {
		t.Errorf("fixture env unexpectedly turned isolated run into exit 0 pass: %s", out)
	}
}

// D-4 and the order of refusals: nothing is created when the run may not start.
func TestAuditRefusals(t *testing.T) {
	good, _ := configDir(t, auditable)
	private, privateReports := configDir(t, strings.Replace(auditable, "network: public", "network: private", 1)+
		"authorization: {grants_file: g.yaml, grant_id: G1}\n")
	open, reports := configDir(t, auditable)
	if err := errors.Join(os.Mkdir(reports, 0o700), os.Chmod(reports, 0o755)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		env  []string
		args []string
		want int
	}{
		{nil, []string{"audit"}, 2},
		{nil, []string{"audit", "--config", good, "--activity", "active"}, 2},
		{[]string{"GODEBUG=x"}, []string{"audit", "--config", good}, 6},
		{nil, []string{"audit", "--config", good + ".none"}, 2},
		{nil, []string{"audit", "--config", private}, 3},
		{nil, []string{"audit", "--config", open}, 6},
	} {
		if code, out := runBinary(t, c.env, c.args...); code != c.want {
			t.Errorf("%v: exit %d, want %d: %s", c.args, code, c.want, out)
		}
	}
	if entries, err := os.ReadDir(reports); err != nil || len(entries) != 0 {
		t.Errorf("refused directory was written: %v %v", entries, err)
	}
	if _, err := os.Stat(privateReports); !errors.Is(err, os.ErrNotExist) {
		t.Error("unauthorized run created storage")
	}
}

func withTestChecks(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "infraguard-testchecks")
	if out, err := exec.Command("go", "build", "-tags", "infraguard_testchecks", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	return bin
}

func TestAuditExitCodesFollowTheReport(t *testing.T) {
	bin := withTestChecks(t)
	for _, c := range []struct {
		check, policy      string
		want               int
		execution, outcome string
	}{
		{"pass", "", 0, "complete", "no_findings"},
		{"fail", "", 5, "complete", "findings"},
		{"fail", "policy: {fail_on: never}\n", 0, "complete", "findings"},
		{"unknown", "", 7, "complete", "undetermined"},
		{"error", "", 4, "incomplete", "undetermined"},
		{"panic", "", 1, "aborted", "undetermined"}, // ADR-0008, IG-M1D-F03
	} {
		config, reports := configDir(t, auditable+c.policy)
		cmd := exec.Command(bin, "audit", "--config", config)
		cmd.Env = []string{"INFRAGUARD_TEST_CHECK=" + c.check}
		out, _ := cmd.CombinedOutput()
		needsStorage(t, string(out))
		got := published(t, reports)
		if cmd.ProcessState.ExitCode() != c.want || got == nil || got.Report.Execution != c.execution || got.Report.Outcome != c.outcome {
			t.Errorf("%s %s: exit %d: %s", c.check, c.policy, cmd.ProcessState.ExitCode(), out)
		}
	}
}

// signalled starts an audit, waits for marker, sends sig and returns how it ended.
func signalled(t *testing.T, bin, mode string, sig syscall.Signal, marker string, second bool) (int, string, time.Duration) {
	t.Helper()
	config, reports := configDir(t, auditable)
	cmd := exec.Command(bin, "audit", "--config", config)
	cmd.Env = []string{"INFRAGUARD_TEST_CHECK=" + mode}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() }).Stop()
	lines := bufio.NewReader(stderr)
	wait := func(text string) {
		for {
			line, err := lines.ReadString('\n')
			needsStorage(t, line)
			if strings.Contains(line, text) {
				return
			}
			if err != nil {
				t.Fatalf("never saw %q", text)
			}
		}
	}
	wait(marker)
	start := time.Now()
	_ = cmd.Process.Signal(sig)
	if second {
		wait("cancelling")
		_ = cmd.Process.Signal(sig)
	}
	_, _ = io.Copy(io.Discard, lines)
	_ = cmd.Wait()
	return cmd.ProcessState.ExitCode(), reports, time.Since(start)
}

func TestAuditSignals(t *testing.T) {
	bin := withTestChecks(t)
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		code, reports, took := signalled(t, bin, "hang", sig, "test check waiting", false)
		got := published(t, reports)
		if code != 4 || got == nil || got.Report.Execution != "aborted" || took > 5*time.Second {
			t.Errorf("%v: exit %d after %v, %+v", sig, code, took, got)
		}
		// A second signal while the report is being written ends at once.
		code, reports, took = signalled(t, bin, "slow-publish", sig, "test check waiting", true)
		if got := published(t, reports); code != 4 || got != nil || took > 5*time.Second {
			t.Errorf("%v twice: exit %d after %v, report %+v", sig, code, took, got)
		}
	}
}

func TestShippedAuditSendsNoPacket(t *testing.T) {
	cmd := exec.Command("bash", "../../scripts/qualification/binary-no-traffic.sh")
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 2 && strings.Contains(string(out), "NOT RUN") {
		t.Skip(string(out))
	}
	if err != nil || !strings.Contains(string(out), "PASS: audit ran") {
		t.Fatalf("%v: %s", err, out)
	}
}
