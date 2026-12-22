//go:build linux

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/netguard"
)

// testRunner records nothing but satisfies the requirement that a start is recorded.
func testRunner() Runner { return Runner{Record: func(Start) error { return nil }} }

func TestRunRecordsTheStartBeforeItAndNeverTheEnvironment(t *testing.T) {
	binPath, entry, _ := compileHostileProbe(t)
	spec := Spec{
		Entry: entry, HostPath: binPath, CheckID: "repo.secrets", DataArgs: []string{"env"},
		Env: map[string]string{"SCANNER_TOKEN": "topsecret"}, Timeout: 15 * time.Second,
	}

	res, err := Runner{}.Run(context.Background(), spec)
	if !errors.Is(err, ErrUnrecorded) || len(res.Stdout) != 0 {
		t.Fatalf("no recorder: err=%v stdout=%q", err, res.Stdout)
	}

	full := errors.New("ledger full")
	res, err = Runner{Record: func(Start) error { return full }}.Run(context.Background(), spec)
	if !errors.Is(err, ErrUnrecorded) || !errors.Is(err, full) || len(res.Stdout) != 0 {
		t.Fatalf("failing recorder: err=%v stdout=%q", err, res.Stdout)
	}

	var got []Start
	_, _ = Runner{Record: func(s Start) error { got = append(got, s); return nil }}.Run(context.Background(), spec)
	if len(got) != 1 {
		t.Fatalf("records = %+v", got)
	}
	s := got[0]
	if s.Tool != entry.Name || s.SHA256 != entry.SHA256 || s.CheckID != "repo.secrets" || !slices.Equal(s.Args, []string{"env"}) {
		t.Fatalf("record = %+v", s)
	}
	if strings.Contains(strings.Join(s.Args, " "), "topsecret") {
		t.Fatal("an environment value was recorded")
	}
}

func TestCanaryProvesTheSandboxAndAFailureStopsEveryScanner(t *testing.T) {
	if err := proveContainment(context.Background(), ""); err != nil {
		t.Fatalf("canary on a qualified host: %v", err)
	}

	binPath, entry, _ := compileHostileProbe(t)
	proofs, records := 0, 0
	c := &Canary{prove: func(context.Context, string) error { proofs++; return errors.New("input was writable") }}
	r := Runner{Canary: c, Record: func(Start) error { records++; return nil }}
	for range 2 {
		res, err := r.Run(context.Background(), Spec{Entry: entry, HostPath: binPath, DataArgs: []string{"env"}})
		if !errors.Is(err, ErrCanary) || len(res.Stdout) != 0 {
			t.Fatalf("err=%v stdout=%q", err, res.Stdout)
		}
	}
	if proofs != 1 || records != 0 {
		t.Fatalf("proofs=%d records=%d", proofs, records)
	}
}

// Outside the sandbox every forbidden action succeeds, so the probes must say so.
func TestCanaryProbesFailWhereNothingContains(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, canaryFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := probeReadOnly(dir); err == nil {
		t.Error("a writable directory passed")
	}
	port, closeFn, err := netguard.CanaryListener()
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if err := probeUnreachable(port); err == nil {
		t.Error("a reachable listener passed")
	}
}

func TestMaskFilesAreEmptyInsideTheSandbox(t *testing.T) {
	binPath, entry, base := compileHostileProbe(t)
	_, repo := hardenDirs(t, base)
	ignore := filepath.Join(repo, ".gitleaksignore")
	if err := os.WriteFile(ignore, []byte("fingerprint"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := testRunner().Run(context.Background(), Spec{
		Entry: entry, HostPath: binPath, DataArgs: []string{"empty", "/repo/.gitleaksignore"},
		RepoDir: repo, MaskFiles: []string{".gitleaksignore"}, Timeout: 15 * time.Second,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "empty-ok") {
		t.Fatalf("err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
	}
	if b, _ := os.ReadFile(ignore); string(b) != "fingerprint" {
		t.Fatalf("host file changed: %q", b)
	}

	link := filepath.Join(repo, "link")
	if err := os.Symlink(ignore, link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{"../x"}, {"a/b"}, {".."}, {"link"}, {"absent"}} {
		if _, err := testRunner().Run(context.Background(), Spec{
			Entry: entry, HostPath: binPath, RepoDir: repo, MaskFiles: bad,
		}); err == nil {
			t.Errorf("mask %q accepted", bad)
		}
	}
}

func TestInspectReportsOkMissingAndMismatch(t *testing.T) {
	dir := makePrivateTempDir(t)
	_, sum := writePrivateBinary(t, dir, "good", []byte("good"), 0o700)
	writePrivateBinary(t, dir, "changed", []byte("other"), 0o700)
	writePrivateBinary(t, dir, "loose", []byte("good"), 0o722)
	var m Manifest
	for _, name := range []string{"good", "changed", "absent", "loose"} {
		e := validEntryForHost(sum)
		e.Name = name
		m.Entries = append(m.Entries, e)
	}
	got := map[string]string{}
	for _, h := range Inspect(m, []string{dir}) {
		got[h.Entry.Name] = h.Status
	}
	want := map[string]string{"good": "ok", "changed": "mismatch", "absent": "missing", "loose": "mismatch"}
	for name, status := range want {
		if got[name] != status {
			t.Errorf("%s: %q, want %q", name, got[name], status)
		}
	}
}
