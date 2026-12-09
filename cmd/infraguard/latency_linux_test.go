//go:build linux

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// grantedUntil is a private-network run whose grant ends at notAfter.
func grantedUntil(t *testing.T, notAfter time.Time) (config, reports string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	doc := []byte("approved\n")
	sum := sha256.Sum256(doc)
	grants := `version: 1
grants:
  - id: GR-1
    activity: baseline
    network: private
    assets: [a.example.com]
    cidrs: [10.0.0.0/24]
    activities: [private-baseline]
    not_before: ` + time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) + `
    not_after: ` + notAfter.UTC().Format(time.RFC3339) + `
    approved_by: Name
    reference: T-1
    document: a.txt
    document_sha256: ` + hex.EncodeToString(sum[:]) + "\n"
	config = filepath.Join(dir, "c.yaml")
	body := `version: 1
project: {name: p, environment: e}
scope: {domains: [a.example.com]}
assessment: {activity: baseline, network: private, modules: [dns]}
authorization: {grants_file: grants.yaml, grant_id: GR-1}
dns: {resolver: "127.0.0.1:9"}
`
	for name, data := range map[string][]byte{"a.txt": doc, "grants.yaml": []byte(grants), "c.yaml": []byte(body)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return config, filepath.Join(dir, "reports")
}

// stopAfter runs an audit whose check waits, ends the run in the way named, and
// returns the time from that moment until the process exited.
func stopAfter(t *testing.T, bin, how string) time.Duration {
	t.Helper()
	notAfter := time.Now().Add(time.Hour)
	if how == "expiry" {
		notAfter = time.Now().Add(3 * time.Second).Truncate(time.Second)
	}
	config, reports := grantedUntil(t, notAfter)
	cmd := exec.Command(bin, "audit", "--config", config)
	cmd.Env = []string{"INFRAGUARD_TEST_CHECK=hang"}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() }).Stop()
	lines := bufio.NewReader(stderr)
	for {
		line, err := lines.ReadString('\n')
		needsStorage(t, line)
		if strings.Contains(line, "test check waiting") {
			break
		}
		if err != nil {
			t.Fatalf("%s: never saw the check wait: %q", how, line)
		}
	}
	var begun time.Time
	switch how {
	case "SIGINT":
		begun = time.Now()
		_ = cmd.Process.Signal(syscall.SIGINT)
	case "SIGTERM":
		begun = time.Now()
		_ = cmd.Process.Signal(syscall.SIGTERM)
	case "revocation":
		begun = time.Now()
		if err := os.WriteFile(config, []byte("changed"), 0o600); err != nil {
			t.Fatal(err)
		}
	case "expiry":
		begun = notAfter
	}
	_, _ = io.Copy(io.Discard, lines)
	_ = cmd.Wait()
	took := time.Since(begun)
	got := published(t, reports)
	if code := cmd.ProcessState.ExitCode(); code != 4 || got == nil || got.Report.Execution != "aborted" {
		t.Fatalf("%s: exit %d, report %+v", how, code, got)
	}
	return took
}

// ADR-0013: how long the command takes to exit once its run is ended, 100
// repetitions each, on a build whose check waits. What is measured, not a
// guarantee under every kernel, filesystem or load. The bound only catches a
// gross change.
func TestQualifyShutdownLatency(t *testing.T) {
	if os.Getenv("INFRAGUARD_QUALIFY") != "1" {
		t.Skip("set INFRAGUARD_QUALIFY=1")
	}
	bin := withTestChecks(t)
	for _, how := range []string{"SIGINT", "SIGTERM", "revocation", "expiry"} {
		var took []time.Duration
		for range 100 {
			took = append(took, stopAfter(t, bin, how))
		}
		slices.Sort(took)
		t.Logf("%s to exit: median %v, 95th %v, worst of 100 %v", how, took[49], took[94], took[99])
		if took[99] > 3*time.Second {
			t.Errorf("%s: worst %v", how, took[99])
		}
	}
}
