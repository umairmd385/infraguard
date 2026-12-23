//go:build linux

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/safefile"
)

func now() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }

func id(c byte) string { return strings.Repeat(string(c), 32) }

// fakeFS lets the tests run on any filesystem. Qualification runs the same
// tests on a real ext4 directory with INFRAGUARD_REAL_FS=1.
func fakeFS(t *testing.T) {
	if os.Getenv("INFRAGUARD_REAL_FS") == "1" {
		return
	}
	old := statfs
	t.Cleanup(func() { statfs = old })
	statfs = func(_ int, st *unix.Statfs_t) error {
		st.Type, st.Bsize, st.Bavail = 0xEF53, 4096, 1<<30
		return nil
	}
}

func rootDir(t *testing.T) string {
	t.Helper()
	fakeFS(t)
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	must(t, os.Chmod(d, 0o700))
	return filepath.Join(d, "reports")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func create(t *testing.T, root, runID string) *Run {
	t.Helper()
	r, err := Create(context.Background(), root, runID, now)
	must(t, err)
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func evidence(t *testing.T, value string) findings.Evidence {
	t.Helper()
	e, err := findings.NewEvidence("dns_record", map[string]string{"name": "a.example", "type": "TXT", "value": value}, now())
	must(t, err)
	return e
}

func report(runID string) findings.Report {
	return findings.Report{
		SchemaVersion: findings.SchemaVersion, ToolVersion: "test", RunID: runID,
		Activity: "baseline", Network: "public",
		TrustStore: "debian-ca-certificates", TrustStoreSHA256: strings.Repeat("1", 64),
		Modules: []string{"dns"}, NotAssessed: []string{"email", "tls", "http"},
		Policy:  findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Digests: map[string]string{"config": strings.Repeat("0", 64)},
		Start:   now(), End: now(),
		Execution: "complete", Outcome: "no_findings",
		Coverage: findings.Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1},
		Checks: []findings.Check{{ID: "dns.resolution", Version: "1", Target: "a.example", State: findings.Pass, Mandatory: true,
			EndpointCoverage: findings.Unverified, Completeness: findings.Complete, Observations: []findings.Observation{{ID: "a.example", Status: findings.Observed}}}},
	}
}

// passed is a completed check with the observation metadata the schema requires.
func passed(target string) findings.Check {
	return findings.Check{ID: "dns.q", Version: "1", Target: target, State: findings.Pass,
		Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
		Observations: []findings.Observation{{ID: target, Status: findings.Observed}}}
}

func aborted(runID string) findings.Report {
	r := report(runID)
	r.Execution, r.Outcome = "aborted", "undetermined"
	return r
}

func inspect(t *testing.T, root, runID string) Result {
	t.Helper()
	res, err := Inspect(root, runID)
	must(t, err)
	return res
}

func incomplete(t *testing.T, root, runID, label string) {
	t.Helper()
	if res := inspect(t, root, runID); res.Published || res.Succeeded() || res.Reason == "" {
		t.Errorf("%s: reported as complete: %+v", label, res)
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

func TestPublishedRunIsCompleteAndPrivate(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	must(t, r.Audit("authorization", map[string]string{"decision": "allowed"}))
	must(t, r.AddEvidence(evidence(t, "v=spf1 -all")))
	incomplete(t, root, id('a'), "before publication")
	digest, err := r.Publish(report(id('a')))
	must(t, err)
	must(t, r.Close())

	dir := filepath.Join(root, id('a'))
	if got := names(t, dir); got != "audit.jsonl evidence-000001.json report.json" {
		t.Errorf("files: %s", got)
	}
	for _, p := range []string{root, dir} {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o700 {
			t.Errorf("%s mode %v", p, st.Mode())
		}
	}
	for _, f := range strings.Fields(names(t, dir)) {
		if st, _ := os.Stat(filepath.Join(dir, f)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", f, st.Mode())
		}
	}
	res := inspect(t, root, id('a'))
	if !res.Published || !res.Succeeded() || res.Digest != digest || res.Report.AuditHead.Seq == 0 {
		t.Fatalf("%+v", res)
	}
}

func TestAbortedReportIsCompleteButNotSuccess(t *testing.T) {
	root := rootDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Create(ctx, root, id('a'), now)
	must(t, err)
	defer r.Close()
	cancel()
	// A cancelled run may record that it was aborted, never that it completed.
	if _, err := r.Publish(report(id('a'))); !errors.Is(err, ErrNotComplete) {
		t.Fatalf("complete after cancellation: %v", err)
	}
	must(t, r.Audit("cancellation", map[string]string{"cause": "signal"}))
	_, err = r.Publish(aborted(id('a')))
	must(t, err)
	if res := inspect(t, root, id('a')); !res.Published || res.Succeeded() {
		t.Fatalf("%+v", res)
	}
}

func TestExistingRunAndConcurrentRuns(t *testing.T) { // AT-15
	// Live runs have a directory each (M2-0 P6); an identifier already used in
	// one is still refused.
	root := rootDir(t)
	create(t, root, id('a')).release()
	if _, err := Create(context.Background(), root, id('a'), now); !errors.Is(err, ErrExists) {
		t.Fatalf("collision: %v", err)
	}
	firstRoot := rootDir(t)
	first := create(t, firstRoot, id('a'))
	roots := map[byte]string{}
	for _, c := range []byte("bcdef") {
		roots[c] = rootDir(t)
	}
	var wg sync.WaitGroup
	for _, c := range "bcdef" {
		wg.Add(1)
		go func(root, runID string) {
			defer wg.Done()
			r, err := Create(context.Background(), root, runID, now)
			if err != nil {
				t.Error(err)
				return
			}
			defer r.Close()
			for range 10 {
				if err := r.AddEvidence(evidence(t, runID)); err != nil {
					t.Error(err)
				}
			}
			if _, err := r.Publish(report(runID)); err != nil {
				t.Error(err)
			}
		}(roots[byte(c)], id(byte(c)))
	}
	wg.Wait()
	for _, c := range "bcdef" {
		if !inspect(t, roots[byte(c)], id(byte(c))).Succeeded() {
			t.Errorf("run %c not complete", c)
		}
	}
	incomplete(t, firstRoot, id('a'), "untouched run")
	_, err := first.Publish(report(id('b')))
	if !errors.Is(err, findings.ErrReport) {
		t.Fatalf("another run's report: %v", err)
	}
	var one, two error
	wg.Add(2)
	go func() { defer wg.Done(); _, one = first.Publish(report(id('a'))) }()
	go func() { defer wg.Done(); _, two = first.Publish(report(id('a'))) }()
	wg.Wait()
	if (one == nil) == (two == nil) {
		t.Fatalf("publish twice: %v / %v", one, two)
	}
}

func TestCreateRefusals(t *testing.T) { // AT-14, AT-24
	root := rootDir(t)
	for _, bad := range []string{"", "..", "a/b", strings.Repeat("A", 32), strings.Repeat("a", 31)} {
		if _, err := Create(context.Background(), root, bad, now); !errors.Is(err, ErrRunID) {
			t.Errorf("run id %q: %v", bad, err)
		}
	}
	must(t, os.Mkdir(root, 0o700))
	for _, mode := range []os.FileMode{0o755, 0o750, 0o500, 0o700 | os.ModeSticky} {
		must(t, os.Chmod(root, mode))
		if _, err := Create(context.Background(), root, id('a'), now); !errors.Is(err, ErrRoot) {
			t.Errorf("mode %v: %v", mode, err)
		}
		if st, _ := os.Stat(root); st.Mode().Perm() != mode.Perm() {
			t.Errorf("mode was changed from %v to %v", mode, st.Mode())
		}
	}
	must(t, os.Chmod(root, 0o700))
	old := statfs
	defer func() { statfs = old }()
	for name, c := range map[string]struct {
		magic int64
		free  uint64
		err   error
		want  error
	}{
		"tmpfs":     {0x01021994, 1 << 30, nil, ErrFilesystem},
		"nfs":       {0x6969, 1 << 30, nil, ErrFilesystem},
		"fuse":      {0x65735546, 1 << 30, nil, ErrFilesystem},
		"overlay":   {0x794c7630, 1 << 30, nil, ErrFilesystem},
		"xfs":       {0x58465342, 1 << 30, nil, ErrFilesystem},
		"unknown":   {0, 1 << 30, nil, ErrFilesystem},
		"no statfs": {0xEF53, 1 << 30, unix.ENOSYS, ErrFilesystem},
		"low space": {0xEF53, (MinFree / 4096) - 1, nil, ErrSpace},
	} {
		statfs = func(_ int, st *unix.Statfs_t) error {
			st.Type, st.Bsize, st.Bavail = c.magic, 4096, c.free
			return c.err
		}
		if _, err := Create(context.Background(), root, id('a'), now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := names(t, root); got != "" {
		t.Errorf("refusals left %q behind", got)
	}
}

func TestOperationsStayInTheHeldDirectory(t *testing.T) { // AT-13
	for name, tamper := range map[string]func(root, dir string){
		"run directory replaced": func(root, dir string) {
			must(t, os.Rename(dir, dir+".moved"))
			must(t, os.Mkdir(dir, 0o700))
		},
		"audit replaced": func(_, dir string) {
			must(t, os.Rename(filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "old")))
			must(t, os.WriteFile(filepath.Join(dir, "audit.jsonl"), nil, 0o600))
		},
		"audit hard linked": func(root, dir string) {
			must(t, os.Link(filepath.Join(dir, "audit.jsonl"), filepath.Join(root, "copy")))
		},
		"audit symlinked": func(root, dir string) {
			must(t, os.Rename(filepath.Join(dir, "audit.jsonl"), filepath.Join(root, "real")))
			must(t, os.Symlink(filepath.Join(root, "real"), filepath.Join(dir, "audit.jsonl")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := rootDir(t)
			r := create(t, root, id('a'))
			tamper(root, filepath.Join(root, id('a')))
			if _, err := r.Publish(report(id('a'))); !errors.Is(err, ErrReplaced) {
				t.Fatalf("publish: %v", err)
			}
			if r.Context().Err() == nil || r.Err() == nil {
				t.Error("failure is not observable")
			}
		})
	}
}

func TestPlantedFilesAreNeverOverwritten(t *testing.T) { // AT-14
	for _, planted := range []string{"report.json", "report.json.partial", "evidence-000001.json"} {
		root := rootDir(t)
		r := create(t, root, id('a'))
		target := filepath.Join(filepath.Dir(root), "victim")
		must(t, os.WriteFile(target, []byte("keep"), 0o600))
		must(t, os.Symlink(target, filepath.Join(root, id('a'), planted)))
		var err error
		if strings.HasPrefix(planted, "evidence") {
			err = r.AddEvidence(evidence(t, "x"))
		} else {
			_, err = r.Publish(report(id('a')))
		}
		must(t, r.Close())
		if body, _ := os.ReadFile(target); err == nil || string(body) != "keep" {
			t.Errorf("%s: err=%v target=%q", planted, err, body)
		}
		if _, statErr := os.Lstat(filepath.Join(root, id('a'), planted)); statErr != nil {
			t.Errorf("%s: a file this run did not create was removed", planted)
		}
		incomplete(t, root, id('a'), planted)
	}
}

// inject makes one storage primitive fail for the n-th matching call.
func inject(t *testing.T, which, name string, short bool) {
	t.Helper()
	oldW, oldS, oldR := writeFile, syncFile, renameNoReplace
	t.Cleanup(func() { writeFile, syncFile, renameNoReplace = oldW, oldS, oldR })
	match := func(f *os.File) bool { return filepath.Base(f.Name()) == name }
	switch which {
	case "write":
		writeFile = func(f *os.File, p []byte) (int, error) {
			if !match(f) {
				return oldW(f, p)
			}
			if short {
				return oldW(f, p[:len(p)/2])
			}
			return 0, unix.ENOSPC
		}
	case "sync":
		syncFile = func(f *os.File) error {
			if match(f) {
				return unix.EIO
			}
			return oldS(f)
		}
	case "rename":
		renameNoReplace = func(int, string, string) error { return unix.EIO }
	}
}

// Simulated disk-full, partial-write, fsync and rename failures. // AT-16
func TestInjectedFailuresNeverLookComplete(t *testing.T) {
	for label, c := range map[string]struct {
		which, name string
		short       bool
	}{
		"disk full on audit":      {"write", "audit.jsonl", false},
		"disk full on evidence":   {"write", "evidence-000001.json", false},
		"disk full on report":     {"write", "report.json.partial", false},
		"short write on report":   {"write", "report.json.partial", true},
		"short write on evidence": {"write", "evidence-000001.json", true},
		"fsync on audit":          {"sync", "audit.jsonl", false},
		"fsync on evidence":       {"sync", "evidence-000001.json", false},
		"fsync on report":         {"sync", "report.json.partial", false},
		"fsync on run directory":  {"sync", dirName, false},
		"rename":                  {"rename", "", false},
	} {
		t.Run(label, func(t *testing.T) {
			root := rootDir(t)
			r := create(t, root, id('a'))
			inject(t, c.which, c.name, c.short)
			err := r.AddEvidence(evidence(t, "x"))
			if err == nil {
				_, err = r.Publish(report(id('a')))
			}
			if err == nil || r.Err() == nil || r.Context().Err() == nil {
				t.Fatalf("failure not observable: %v / %v", err, r.Err())
			}
			// A failed run can never publish success afterwards.
			if _, err := r.Publish(report(id('a'))); err == nil {
				t.Fatal("published complete after a failure")
			}
			must(t, r.Close())
			incomplete(t, root, id('a'), label)
			for _, f := range []string{"report.json.partial", ".reserve"} {
				if _, err := os.Lstat(filepath.Join(root, id('a'), f)); err == nil {
					t.Errorf("%s left behind", f) // N29
				}
			}
		})
	}
}

func TestStartFailsWhenTheAuditCannotBeWritten(t *testing.T) { // S15
	for _, which := range []string{"write", "sync"} {
		root := rootDir(t)
		inject(t, which, "audit.jsonl", false)
		if r, err := Create(context.Background(), root, id('a'), now); err == nil || r != nil {
			t.Fatalf("%s: run created", which)
		}
		incomplete(t, root, id('a'), which)
	}
}

func TestTamperingIsRecognised(t *testing.T) {
	publish := func() (string, string) {
		root := rootDir(t)
		r := create(t, root, id('a'))
		must(t, r.AddEvidence(evidence(t, "x")))
		_, err := r.Publish(report(id('a')))
		must(t, err)
		must(t, r.Close())
		return root, filepath.Join(root, id('a'))
	}
	edit := func(path string, fn func(string) string) {
		b, err := os.ReadFile(path)
		must(t, err)
		must(t, os.WriteFile(path, []byte(fn(string(b))), 0o600))
	}
	dropLast := func(s string) string {
		s = strings.TrimSuffix(s, "\n")
		return s[:strings.LastIndex(s, "\n")+1]
	}
	for label, tamper := range map[string]func(dir string){
		"report edited": func(d string) {
			edit(filepath.Join(d, "report.json"), func(s string) string { return strings.Replace(s, `"test"`, `"TEST"`, 1) })
		},
		"report deleted":      func(d string) { must(t, os.Remove(filepath.Join(d, "report.json"))) },
		"audit deleted":       func(d string) { must(t, os.Remove(filepath.Join(d, "audit.jsonl"))) },
		"audit end truncated": func(d string) { edit(filepath.Join(d, "audit.jsonl"), dropLast) },
		"audit tail truncated": func(d string) {
			edit(filepath.Join(d, "audit.jsonl"), func(s string) string { return dropLast(dropLast(s)) })
		},
		"audit modified": func(d string) {
			edit(filepath.Join(d, "audit.jsonl"), func(s string) string { return strings.Replace(s, `"evidence"`, `"handle"`, 1) })
		},
		"evidence edited": func(d string) {
			edit(filepath.Join(d, "evidence-000001.json"), func(s string) string { return strings.Replace(s, `"x"`, `"y"`, 1) })
		},
		"evidence deleted": func(d string) { must(t, os.Remove(filepath.Join(d, "evidence-000001.json"))) },
		"report writable":  func(d string) { must(t, os.Chmod(filepath.Join(d, "report.json"), 0o660)) },
	} {
		root, dir := publish()
		if !inspect(t, root, id('a')).Succeeded() {
			t.Fatal("setup")
		}
		tamper(dir)
		incomplete(t, root, id('a'), label)
	}
	// A report copied from another run is not this run's report.
	root, dir := publish()
	other := create(t, root, id('b'))
	body, err := os.ReadFile(filepath.Join(dir, "report.json"))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(root, id('b'), "report.json"), body, 0o600))
	must(t, other.Close())
	incomplete(t, root, id('b'), "borrowed report")
}

func TestSecretsAreAbsentFromEveryStoredFile(t *testing.T) { // AT-17
	const s = "SEEDSECRET123"
	root := rootDir(t)
	r := create(t, root, id('a'))
	must(t, r.Audit("error", map[string]string{"message": "token=" + s}))
	e := evidence(t, "password="+s+" https://u:"+s+"@example.com/?q="+s)
	must(t, r.AddEvidence(e))
	rep := report(id('a'))
	rep.Resolver = "https://u:" + s + "@x"
	rep.Checks[0].Reason = "secret: " + s
	_, err := r.Publish(rep)
	must(t, err)
	must(t, r.Close())
	for _, f := range strings.Fields(names(t, filepath.Join(root, id('a')))) {
		body, err := os.ReadFile(filepath.Join(root, id('a'), f))
		must(t, err)
		if strings.Contains(string(body), s) {
			t.Errorf("%s contains the seeded secret", f)
		}
	}
}

func TestBudgetsStopOrMarkTheRun(t *testing.T) { // RESOURCE-LIMITS
	root := rootDir(t)
	r := create(t, root, id('a'))
	r.limits.evidence = 600
	var err error
	for range 20 {
		if err = r.AddEvidence(evidence(t, strings.Repeat("v", 100))); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrEvidenceLimit) || r.Err() != nil {
		t.Fatalf("evidence total: %v / %v", err, r.Err())
	}
	if _, err := r.Publish(report(id('a'))); !errors.Is(err, findings.ErrReport) {
		t.Fatalf("report hiding the omission: %v", err)
	}
	rep := report(id('a'))
	rep.Execution, rep.Outcome, rep.Omitted.Evidence = "incomplete", "undetermined", 1
	_, err = r.Publish(rep)
	must(t, err)

	must(t, r.Close())
	r = create(t, root, id('b'))
	r.limits.disk = r.written + 100
	if err := r.AddEvidence(evidence(t, "x")); !errors.Is(err, ErrBudget) || r.Err() == nil {
		t.Fatalf("disk budget: %v", err)
	}
	must(t, r.Close())
	// Leave enough room for the evidence file itself, but not its ledger record.
	r = create(t, root, id('d'))
	ev := evidence(t, "x")
	evBody, _ := json.Marshal(ev)
	r.limits.disk = r.diskUsed() + int64(len(evBody)) + audit.MaxLine - 1
	if err := r.AddEvidence(ev); !errors.Is(err, ErrBudget) || r.Err() == nil {
		t.Fatalf("evidence ledger budget: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, id('d'), "evidence-000001.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned evidence file created on ErrBudget: %v", err)
	}

	// Too large for the report limit: a summary that says it is incomplete.
	must(t, r.Close())
	r = create(t, root, id('c'))
	r.limits.report = 1200
	big := report(id('c'))
	for i := range 40 {
		big.Checks = append(big.Checks, findings.Check{ID: "dns.x", Version: "1", Target: strings.Repeat("a", i+1), State: findings.Pass,
			EndpointCoverage: findings.Unverified, Completeness: findings.Complete, Observations: []findings.Observation{{ID: "one", Status: findings.Observed}}})
	}
	big.Coverage.Conclusive, big.Coverage.Applicable = 41, 41
	_, err = r.Publish(big)
	must(t, err)
	res := inspect(t, root, id('c'))
	if !res.Published || res.Succeeded() || res.Report.Execution != "incomplete" ||
		res.Report.Coverage.Status != "insufficient" || len(res.Report.Checks) != 0 {
		t.Fatalf("%+v", res.Report)
	}
}

func TestAuditFullStopsTheRunButAllowsAnIncompleteReport(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	r.ledger.Restrict(2000, 1200)
	var err error
	for range 50 {
		if err = r.Audit("error", map[string]string{"code": "x"}); err != nil {
			break
		}
	}
	if err == nil || r.Err() == nil || r.Context().Err() == nil {
		t.Fatalf("full audit not observable: %v", err)
	}
	if _, err := r.Publish(report(id('a'))); err == nil {
		t.Fatal("complete report after the audit filled")
	}
	_, err = r.Publish(aborted(id('a')))
	must(t, err)
	if res := inspect(t, root, id('a')); !res.Published || res.Succeeded() {
		t.Fatalf("%+v", res)
	}
}

func TestCloseCleansOnlyItsOwnTemporaries(t *testing.T) { // N29
	root := rootDir(t)
	// An earlier run that died: its temporaries remain and, with its
	// descriptors gone, its lock does not (M2-0 P6).
	create(t, root, id('b')).release()
	r := create(t, root, id('a'))
	must(t, r.AddEvidence(evidence(t, "x")))
	must(t, r.Close())
	must(t, r.Close())
	if got := names(t, filepath.Join(root, id('a'))); got != "audit.jsonl evidence-000001.json" {
		t.Errorf("after close: %s", got)
	}
	if got := names(t, filepath.Join(root, id('b'))); got != ".reserve audit.jsonl" {
		t.Errorf("other run touched: %s", got)
	}
	if err := r.Audit("error", nil); !errors.Is(err, ErrClosed) {
		t.Errorf("after close: %v", err)
	}
	if _, err := r.Publish(report(id('a'))); !errors.Is(err, ErrClosed) {
		t.Errorf("publish after close: %v", err)
	}
}

// A real process is killed at each step of publication. This exercises process
// crashes, not power loss. // AT-18
var stages = []string{"created", "partial-half", "partial-synced", "announced", "renamed", "directory-synced", "ended"}

func TestCrashHelper(t *testing.T) {
	stage, root := os.Getenv("IG_CRASH_STAGE"), os.Getenv("IG_CRASH_ROOT")
	if root == "" {
		t.Skip("helper process only")
	}
	fakeFS(t)
	kill := func() { _ = syscall.Kill(os.Getpid(), syscall.SIGKILL); select {} }
	if stage == "file-size-limit" {
		// A real write failure without filling any disk.
		r := create(t, root, id('a'))
		signal.Ignore(syscall.SIGXFSZ)
		var old unix.Rlimit
		must(t, unix.Getrlimit(unix.RLIMIT_FSIZE, &old))
		// Lifted again before exit: the test binary writes files of its own.
		defer func() { must(t, unix.Setrlimit(unix.RLIMIT_FSIZE, &old)) }()
		must(t, unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 700, Max: old.Max}))
		err := r.AddEvidence(evidence(t, strings.Repeat("v", 2000)))
		_, pubErr := r.Publish(report(id('a')))
		out, _ := json.Marshal([]bool{err != nil, pubErr != nil, r.Err() != nil})
		_, _ = os.Stdout.Write(append([]byte("RESULT "), out...))
		return
	}
	crash = func(at string) {
		if at == stage {
			kill()
		}
	}
	r := create(t, root, id('a'))
	_, _ = r.Publish(report(id('a')))
}

func child(t *testing.T, stage, root string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$")
	cmd.Env = append(os.Environ(), "IG_CRASH_STAGE="+stage, "IG_CRASH_ROOT="+root)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestKilledProcessNeverLooksComplete(t *testing.T) {
	for _, stage := range stages {
		root := rootDir(t)
		out, err := child(t, stage, root)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatalf("%s: child was not killed: %v %s", stage, err, out)
		}
		res := inspect(t, root, id('a'))
		// Only after the end record is durable may it count.
		if res.Succeeded() != (stage == "ended") {
			t.Errorf("killed at %s: complete=%v reason=%q", stage, res.Published, res.Reason)
		}
	}
}

// Pins down the exact publication commit point (M1E-B03) by cancelling the
// parent context, deterministically, at each existing fault-injection
// stage. Cancellation strictly before the commit point (through
// "partial-synced") must prevent a complete report from counting;
// cancellation at or after it ("announced" onward — the point where
// report-publishing is already durably appended) must not retroactively
// undo an already-committed publication. This is the logical cutoff the
// B03 recheck in Publish enforces, made explicit and tested per stage
// rather than asserted only in a comment.
func TestCancellationAtEachPublicationStagePinsTheCommitPoint(t *testing.T) {
	committed := map[string]bool{"announced": true, "renamed": true, "directory-synced": true, "ended": true}
	for _, stage := range stages {
		root := rootDir(t)
		ctx, cancel := context.WithCancel(context.Background())
		old := crash
		crash = func(at string) {
			if at == stage {
				cancel()
			}
		}
		r, err := Create(ctx, root, id('a'), now) // "created" fires here
		must(t, err)
		_, pubErr := r.Publish(report(id('a')))
		crash = old
		wantCommitted := committed[stage]
		if wantCommitted != (pubErr == nil) {
			t.Errorf("stage %s: Publish error=%v, want committed=%v", stage, pubErr, wantCommitted)
		}
		_ = r.Close()
		res := inspect(t, root, id('a'))
		if res.Succeeded() != wantCommitted {
			t.Errorf("stage %s: Succeeded=%v reason=%q, want committed=%v", stage, res.Succeeded(), res.Reason, wantCommitted)
		}
	}
}

func TestRealWriteFailureFromFileSizeLimit(t *testing.T) { // AT-16
	root := rootDir(t)
	out, err := child(t, "file-size-limit", root)
	if err != nil || !strings.Contains(out, "RESULT [true,true,true]") {
		t.Fatalf("%v: %s", err, out)
	}
	incomplete(t, root, id('a'), "file size limit")
}

// Once a digest is announced there is no second publication: it would make an
// honest ledger look tampered with.
func TestNoSecondPublicationAfterAnnouncing(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	inject(t, "rename", "", false)
	if _, err := r.Publish(report(id('a'))); err == nil {
		t.Fatal("rename failure ignored")
	}
	renameNoReplace = func(dirfd int, from, to string) error {
		return unix.Renameat2(dirfd, from, dirfd, to, unix.RENAME_NOREPLACE)
	}
	if _, err := r.Publish(aborted(id('a'))); !errors.Is(err, ErrPublished) {
		t.Fatalf("second publication: %v", err)
	}
	must(t, r.Close())
	log, err := os.ReadFile(filepath.Join(root, id('a'), "audit.jsonl"))
	must(t, err)
	if strings.Count(string(log), `"report-publishing"`) != 1 {
		t.Errorf("ledger:\n%s", log)
	}
}

// A failure to release the terminal-space reservation is best-effort
// (LIMITATIONS): it must never fail the run or block publication, since the
// reservation is advisory. It must also not be double-charged against the
// disk budget once it is believed released (M1E-M02).
func TestReservationReleaseFailureDoesNotBlockPublication(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	old := unlinkAt
	t.Cleanup(func() { unlinkAt = old })
	unlinkAt = func(dirfd int, name string) error { return unix.EIO }
	if _, err := r.Publish(report(id('a'))); err != nil {
		t.Fatalf("publish failed despite reservation-release being best-effort: %v", err)
	}
	// An uncertain unlink failure must keep the reservation charged against
	// the budget: release accounting is a safety property, not merely a
	// bookkeeping detail freed on every best-effort attempt (M1E-H03-B).
	if !r.reserved {
		t.Error("reservation accounting released despite an unlink failure that was not ENOENT")
	}
	must(t, r.Close())
	if res := inspect(t, root, id('a')); !res.Succeeded() {
		t.Fatalf("%+v", res)
	}
}

// A successful unlink, or one that finds the reservation already gone,
// correctly releases the accounting (the other half of M1E-H03-B).
func TestReservationAccountingReleasedOnConfirmedRemoval(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	old := unlinkAt
	t.Cleanup(func() { unlinkAt = old })
	unlinkAt = func(dirfd int, name string) error { return unix.ENOENT }
	if _, err := r.Publish(report(id('a'))); err != nil {
		t.Fatalf("publish failed: %v", err)
	}
	if r.reserved {
		t.Error("reservation accounting retained despite a confirmed-absent (ENOENT) unlink result")
	}
	must(t, r.Close())
}

// An ordinary audit append must respect the same aggregate disk budget as
// evidence and report writes: it must not be able to grow storage past the
// configured limit just because only AddEvidence/Publish had an explicit
// pre-check (M1E-H03-A).
// A short write can leave bytes on disk that r.written never advances past
// (M1E-H03-C): the counter only advances on a confirmed-complete write. This
// proves the actual mitigation — the run fails closed on the very first
// short write and nothing can grow the directory any further afterward, so
// the unaccounted remainder cannot accumulate across repeated operations.
func TestShortWriteFailureStopsAllFurtherGrowth(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	inject(t, "write", "evidence-000001.json", true) // short write, not a clean failure
	if err := r.AddEvidence(evidence(t, "x")); err == nil {
		t.Fatal("short write on evidence was not reported as a failure")
	}
	// From here the run must be permanently dead: no further operation may
	// add even one more byte, however small, regardless of type.
	if err := r.Audit("handle", map[string]string{"asset": "a.example"}); err == nil {
		t.Error("Audit succeeded after a short-write failure")
	}
	if err := r.AddEvidence(evidence(t, "y")); err == nil {
		t.Error("AddEvidence succeeded after a short-write failure")
	}
	if _, err := r.Publish(report(id('a'))); err == nil {
		t.Error("Publish succeeded after a short-write failure")
	}
}

// A report whose AuditHead points to some other valid-but-not-immediately-
// preceding ledger position must be refused: the binding is to the exact
// record before this report's own publication, not merely any earlier
// valid one (M1E-H04). This specifically exercises the new exact-adjacency
// check: the substituted seq/hash pair is a genuinely valid position in
// the same verified chain, so the pre-existing "exists somewhere" check
// alone would accept it.
func TestAuditHeadMustBeExactlyThePrecedingRecord(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	must(t, r.Audit("authorization", map[string]string{"asset": "a.example", "decision": "allowed"}))
	_, err := r.Publish(report(id('a')))
	must(t, err)
	must(t, r.Close())

	ledger, err := os.ReadFile(root + "/" + id('a') + "/" + auditName)
	must(t, err)
	var earlier struct {
		Seq  int    `json:"seq"`
		Hash string `json:"hash"`
	}
	for _, line := range strings.Split(strings.TrimSpace(string(ledger)), "\n") {
		must(t, json.Unmarshal([]byte(line), &earlier))
		if earlier.Seq == 1 { // run-start: a real, earlier, valid position
			break
		}
	}

	body, err := os.ReadFile(root + "/" + id('a') + "/" + reportName)
	must(t, err)
	var raw map[string]any
	must(t, json.Unmarshal(body, &raw))
	raw["audit_head"] = map[string]any{"seq": earlier.Seq, "hash": earlier.Hash}
	tampered, err := json.Marshal(raw)
	must(t, err)
	must(t, os.WriteFile(root+"/"+id('a')+"/"+reportName, tampered, 0o600))

	res, err := Inspect(root, id('a'))
	must(t, err)
	if res.Succeeded() || res.Reason == "" {
		t.Fatalf("audit head pointing at a real but non-adjacent chain position was accepted: %+v", res)
	}
}

// memFile is a minimal in-memory audit.File (io.Writer + Sync), for
// building a ledger directly instead of going through a real Run.
type memFile struct{ bytes.Buffer }

func (m *memFile) Sync() error { return nil }

// A mutation-qualification run (M1E-H04-AUDITHEAD) found that the test
// above does not actually isolate the AuditHead check it targets: tampering
// an already-published report's bytes changes its digest, so Inspect's
// earlier digest check ("audit ledger does not record the end of this
// publication") rejects it first -- the AuditHead check at issue is never
// reached, with or without the fix. This builds a ledger and report
// directly, instead of tampering a published one, so the report's digest
// genuinely matches what the ledger announces and the AuditHead check is
// exercised on its own: a report whose AuditHead points at a real,
// hash-valid, but non-adjacent earlier position in the same chain (here,
// run-start instead of the authorization record immediately preceding
// report-publishing) must still be rejected (M1E-H04).
func TestAuditHeadNonAdjacentPositionRejectedEvenWithMatchingDigest(t *testing.T) {
	var f memFile
	ledger, err := audit.New(&f, id('a'), os.Geteuid(), now)
	must(t, err)
	runStartSeq, runStartHash := ledger.Head()

	must(t, ledger.Append("authorization", map[string]string{"asset": "a.example", "decision": "allowed"}))

	rep := report(id('a'))
	rep.AuditHead = findings.AuditHead{Seq: runStartSeq, Hash: runStartHash}
	body, err := json.Marshal(rep)
	must(t, err)
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])

	must(t, ledger.Append("report-publishing", map[string]string{"sha256": digest}))
	must(t, ledger.Append("run-end", map[string]string{"sha256": digest, "execution": rep.Execution}))

	root := rootDir(t)
	runDir := filepath.Join(root, id('a'))
	must(t, os.MkdirAll(runDir, 0o700))
	must(t, os.WriteFile(filepath.Join(runDir, reportName), body, 0o600))
	must(t, os.WriteFile(filepath.Join(runDir, auditName), f.Bytes(), 0o600))

	res, err := Inspect(root, id('a'))
	must(t, err)
	if res.Succeeded() || res.Reason == "" {
		t.Fatalf("report whose AuditHead points at an earlier real chain position (not PublishedAt-1), with a digest that genuinely matches the ledger's own announcement, was accepted: %+v", res)
	}
}

// The report's own bytes must be charged against the disk budget before
// the publication-related audit appends (report-publishing, run-end) are
// checked against it, not only once Publish fully returns (M1E-H03).
func TestReportBytesAreChargedBeforeTrailingAuditAppends(t *testing.T) {
	// A mutation-qualification run found that asserting this through a
	// deliberately tight disk budget doesn't isolate the fix: the trailing
	// append()'s own check adds the conservative audit.MaxLine bound (not
	// the actual record size), and a second, earlier pre-check in Publish
	// sees the still-held 1MiB reservation that gets released only later
	// -- no single budget value can be tight enough to be decided by the
	// fix's few-hundred-byte margin while also surviving both of those
	// much larger, unrelated checks. Hooking the existing crash() test
	// seam instead observes the actual invariant directly: r.written must
	// already include the report's own bytes by the time Publish reaches
	// the point the trailing audit-budget-checked appends begin, with
	// ample budget so Publish completes normally and nothing else is
	// inferred from timing or arithmetic (M1E-H03).
	old := crash
	t.Cleanup(func() { crash = old })

	root := rootDir(t)
	r := create(t, root, id('a'))
	rep := report(id('a'))

	var capturedWritten int64 = -1
	crash = func(at string) {
		if at == "written-charged" {
			capturedWritten = r.written
		}
	}

	if _, err := r.Publish(rep); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if capturedWritten <= 0 {
		t.Fatalf("report's own bytes were not yet charged to r.written by the time the trailing audit-budget-checked appends begin (captured %d)", capturedWritten)
	}
}

// A cancelled run must not accept ordinary evidence writes, the same as it
// already refuses ordinary Audit calls: cancelling the parent context (as
// an external caller would, through the context passed to Create) cancels
// r.ctx without necessarily setting r.err, which AddEvidence's switch did
// not check (M1E-R2-H03).
func TestAddEvidenceRefusesAfterCancellation(t *testing.T) {
	root := rootDir(t)
	parent, cancel := context.WithCancel(context.Background())
	r, err := Create(parent, root, id('a'), now)
	must(t, err)
	t.Cleanup(func() { _ = r.Close() })
	cancel()
	if err := r.AddEvidence(evidence(t, "x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestOrdinaryAuditAppendRespectsTheDiskBudget(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	r.limits.disk = r.diskUsed() // already at budget: no more room at all
	if err := r.Audit("handle", map[string]string{"asset": "a.example"}); !errors.Is(err, ErrBudget) {
		t.Fatalf("got %v, want ErrBudget", err)
	}
	if err := r.Err(); !errors.Is(err, ErrBudget) {
		t.Fatalf("run not marked failed: %v", err)
	}
}

// Independent OS processes, not goroutines, creating runs under the same
// root never corrupt or redirect each other's run directory, even when
// started concurrently (M1E-M03): each run's own exclusive directory
// creation (Create) is the actual isolation boundary, and this exercises it
// across real process boundaries rather than within one address space.
func TestConcurrentOSProcessesDoNotCorruptEachOthersRun(t *testing.T) {
	if os.Getenv("INFRAGUARD_CROSS_PROCESS") != "1" {
		t.Skip("set INFRAGUARD_CROSS_PROCESS=1 to run cross-process isolation (spawns real child processes)")
	}
	root := rootDir(t)
	const n = 4
	var wg sync.WaitGroup
	results := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=TestCrossProcessHelper")
			cmd.Env = append(os.Environ(), "INFRAGUARD_CROSS_PROCESS_HELPER=1",
				"INFRAGUARD_CROSS_PROCESS_ROOT="+root, "INFRAGUARD_CROSS_PROCESS_RUNID="+id('a'))
			results[i] = cmd.Run()
		}(i)
	}
	wg.Wait()
	ok, exists := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			ok++
		case errors.As(err, new(*exec.ExitError)):
			exists++ // lost the exclusive-create race to another process
		default:
			t.Fatalf("unexpected helper failure: %v", err)
		}
	}
	if ok != 1 || ok+exists != n {
		t.Fatalf("exactly one process should create+publish the run; got ok=%d other=%d", ok, exists)
	}
	if res := inspect(t, root, id('a')); !res.Succeeded() {
		t.Fatalf("%+v", res)
	}
}

// TestCrossProcessHelper is not a real test: it is re-executed as a child
// process by TestConcurrentOSProcessesDoNotCorruptEachOthersRun. It must
// itself be skipped under `go test` unless invoked that way, or it would
// race the other tests in this file over directories it does not control.
func TestCrossProcessHelper(t *testing.T) {
	if os.Getenv("INFRAGUARD_CROSS_PROCESS_HELPER") != "1" {
		t.Skip("helper process only")
	}
	root := os.Getenv("INFRAGUARD_CROSS_PROCESS_ROOT")
	runID := os.Getenv("INFRAGUARD_CROSS_PROCESS_RUNID")
	r, err := Create(context.Background(), root, runID, now)
	if err != nil {
		os.Exit(1) // lost the race for the run directory: expected for n-1 processes
	}
	if _, err := r.Publish(report(runID)); err != nil {
		os.Exit(1)
	}
	_ = r.Close()
}

// A renamed report root does not redirect a run: it keeps writing where it
// started, and nothing appears at the new path.
func TestReplacedReportRootDoesNotRedirect(t *testing.T) { // AT-13
	root := rootDir(t)
	r := create(t, root, id('a'))
	must(t, os.Rename(root, root+".moved"))
	must(t, os.Mkdir(root, 0o700))
	must(t, r.AddEvidence(evidence(t, "x")))
	_, err := r.Publish(report(id('a')))
	must(t, err)
	if got := names(t, root); got != "" {
		t.Errorf("written to the replacement: %s", got)
	}
	if !inspect(t, root+".moved", id('a')).Succeeded() {
		t.Error("original root lacks the report")
	}
}

// report.json is visible but its directory entry is not known to be durable.
func TestDirectorySyncFailureAfterRenameDoesNotCount(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	oldSync, oldCrash := syncFile, crash
	t.Cleanup(func() { syncFile, crash = oldSync, oldCrash })
	renamed := false
	crash = func(stage string) { renamed = renamed || stage == "renamed" }
	syncFile = func(f *os.File) error {
		if renamed && filepath.Base(f.Name()) == dirName {
			return unix.EIO
		}
		return oldSync(f)
	}
	if _, err := r.Publish(report(id('a'))); err == nil || r.Err() == nil {
		t.Fatal("failure after rename ignored")
	}
	if _, err := os.Stat(filepath.Join(root, id('a'), reportName)); err != nil {
		t.Fatalf("setup: %v", err)
	}
	incomplete(t, root, id('a'), "directory sync after rename")
}

// A symlink is stopped by O_NOFOLLOW; an existing regular file needs O_EXCL.
func TestPlantedRegularFilesAreNeverOverwritten(t *testing.T) { // AT-14
	for _, planted := range []string{"report.json.partial", "evidence-000001.json"} {
		root := rootDir(t)
		r := create(t, root, id('a'))
		path := filepath.Join(root, id('a'), planted)
		must(t, os.WriteFile(path, []byte("keep"), 0o600))
		var err error
		if strings.HasPrefix(planted, "evidence") {
			err = r.AddEvidence(evidence(t, "x"))
		} else {
			_, err = r.Publish(report(id('a')))
		}
		must(t, r.Close())
		if body, _ := os.ReadFile(path); err == nil || string(body) != "keep" {
			t.Errorf("%s: err=%v content=%q", planted, err, body)
		}
		incomplete(t, root, id('a'), planted)
	}
}

// IG-M1D-F02: the commit point holds for every report that does not say it was
// aborted, not only for a complete one. An aborted report may still be
// published when the run was cancelled before the point.
func TestCancellationBeforeTheCommitPointOnlyAllowsAnAbortedReport(t *testing.T) {
	committed := map[string]bool{"announced": true, "renamed": true, "directory-synced": true, "ended": true}
	for _, kind := range []string{"complete", "incomplete", "aborted"} {
		for _, stage := range stages {
			root := rootDir(t)
			ctx, cancel := context.WithCancel(context.Background())
			old := crash
			var reached []string
			crash = func(at string) {
				reached = append(reached, at)
				if at == stage {
					cancel()
				}
			}
			r, err := Create(ctx, root, id('a'), now)
			must(t, err)
			rep := report(id('a'))
			switch kind {
			case "incomplete":
				rep.Execution, rep.Outcome = "incomplete", "undetermined"
			case "aborted":
				rep = aborted(id('a'))
			}
			_, pubErr := r.Publish(rep)
			crash = old
			// "created" is cancelled before Publish starts, which only an aborted
			// report survives; later stages are decided by the commit point.
			want := committed[stage] || kind == "aborted"
			if want != (pubErr == nil) {
				t.Errorf("%s at %s: Publish error=%v, want committed=%v", kind, stage, pubErr, want)
			}
			if stage == "created" && kind != "aborted" && slices.Contains(reached, "partial-half") {
				t.Errorf("%s: began writing the report of a cancelled run", kind)
			}
			if stage == "created" && kind != "aborted" {
				// Refused before anything was written: the run is not spent, and an
				// aborted report can still follow (the CLI does exactly this).
				if _, err := r.Publish(aborted(id('a'))); err != nil {
					t.Errorf("%s: aborted report after the refusal: %v", kind, err)
				}
				want = true
			}
			_ = r.Close()
			if res := inspect(t, root, id('a')); res.Published != want {
				t.Errorf("%s at %s: Published=%v reason=%q, want %v", kind, stage, res.Published, res.Reason, want)
			}
		}
	}
}

// IG-M1D-R1: a report refused because the run was cancelled while the partial
// file was being written leaves the run able to publish an aborted report, and
// the refused partial file is no longer charged against the disk budget.
func TestCancelledPartialWriteAllowsAnAbortedRetryWithTrueAccounting(t *testing.T) {
	for _, kind := range []string{"complete", "incomplete"} {
		for _, stage := range []string{"partial-half", "partial-synced"} {
			root := rootDir(t)
			ctx, cancel := context.WithCancel(context.Background())
			old := crash
			crash = func(at string) {
				if at == stage {
					cancel()
				}
			}
			r, err := Create(ctx, root, id('a'), now)
			must(t, err)
			rep := report(id('a'))
			if kind == "incomplete" {
				rep.Execution, rep.Outcome = "incomplete", "undetermined"
			}
			_, pubErr := r.Publish(rep)
			crash = old
			if !errors.Is(pubErr, ErrNotComplete) {
				t.Fatalf("%s at %s: %v", kind, stage, pubErr)
			}
			if _, err := os.Stat(filepath.Join(root, id('a'), partialName)); err == nil {
				t.Errorf("%s at %s: the refused partial file remains", kind, stage)
			}
			if _, err := r.Publish(aborted(id('a'))); err != nil {
				t.Fatalf("%s at %s: aborted retry: %v", kind, stage, err)
			}
			var onDisk int64
			entries, err := os.ReadDir(filepath.Join(root, id('a')))
			must(t, err)
			for _, entry := range entries {
				info, err := entry.Info()
				must(t, err)
				onDisk += info.Size()
			}
			if gap := onDisk - r.diskUsed(); gap != 0 {
				t.Errorf("%s at %s: %d bytes on disk are not accounted for (or the reverse)", kind, stage, gap)
			}
			must(t, r.Close())
			if res := inspect(t, root, id('a')); !res.Published {
				t.Errorf("%s at %s: not published: %q", kind, stage, res.Reason)
			}
		}
	}
}

func encodedReportLen(r *Run, rep findings.Report) (int64, error) {
	probe := scrub(rep)
	seq, head := r.ledger.Head()
	probe.AuditHead = findings.AuditHead{Seq: seq, Hash: head}
	body, err := json.Marshal(probe)
	if err != nil {
		return 0, err
	}
	return int64(len(body)), nil
}

func dirBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var total int64
	entries, err := os.ReadDir(dir)
	must(t, err)
	for _, entry := range entries {
		info, err := entry.Info()
		must(t, err)
		total += info.Size()
	}
	return total
}

func TestPublishReclaimsReserveForDiskBudget(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	rep := report(id('a'))
	bodyLen, err := encodedReportLen(r, rep)
	must(t, err)
	// Fits only after reclaiming the 1 MiB .reserve allocation, with full room
	// for both trailing audit records (2 * audit.MaxLine).
	r.limits.disk = r.diskUsed() - reserveSize + bodyLen + 2*audit.MaxLine
	if r.diskUsed()+bodyLen+2*audit.MaxLine <= r.limits.disk {
		t.Fatalf("test setup error: report already fits without reclaiming .reserve")
	}
	if _, err := r.Publish(rep); err != nil {
		t.Fatalf("Publish failed despite reclaiming .reserve: %v", err)
	}
	if r.reserved {
		t.Error("r.reserved remained true after reclaiming .reserve")
	}
	if r.diskUsed() > r.limits.disk {
		t.Errorf("diskUsed %d exceeded limit %d", r.diskUsed(), r.limits.disk)
	}
	must(t, r.Close())
	if res := inspect(t, root, id('a')); !res.Succeeded() {
		t.Fatalf("published run failed inspection: %+v", res)
	}

	// If .reserve cannot be unlinked under a tight budget that depends on freeing
	// it, Publish must refuse with ErrBudget before creating partial/report files.
	r2 := create(t, root, id('b'))
	rep2 := report(id('b'))
	bodyLen2, err := encodedReportLen(r2, rep2)
	must(t, err)
	r2.limits.disk = r2.diskUsed() - reserveSize + bodyLen2 + 2*audit.MaxLine
	oldUnlink := unlinkAt
	unlinkAt = func(int, string) error { return unix.EIO }
	t.Cleanup(func() { unlinkAt = oldUnlink })
	if _, err := r2.Publish(rep2); !errors.Is(err, ErrBudget) {
		t.Fatalf("Publish with failed .reserve unlink: got %v, want ErrBudget", err)
	}
	unlinkAt = oldUnlink
	if !r2.reserved {
		t.Error("r2.reserved cleared despite unlinkAt returning EIO")
	}
	for _, name := range []string{partialName, reportName} {
		if _, err := os.Stat(filepath.Join(root, id('b'), name)); err == nil {
			t.Errorf("%s created despite ErrBudget", name)
		}
	}
}

func TestPublishRefusesBudgetExceededBeforeWritingReport(t *testing.T) {
	t.Run("over budget even with reserve reclaimed", func(t *testing.T) {
		root := rootDir(t)
		r := create(t, root, id('a'))
		rep := report(id('a'))
		bodyLen, err := encodedReportLen(r, rep)
		must(t, err)
		// One byte short of bodyLen + 2*audit.MaxLine even after freeing .reserve.
		r.limits.disk = r.diskUsed() - reserveSize + bodyLen + 2*audit.MaxLine - 1
		if _, err := r.Publish(rep); !errors.Is(err, ErrBudget) {
			t.Fatalf("Publish: got %v, want ErrBudget", err)
		}
		if !r.reserved {
			t.Error(".reserve accounting was released despite pre-check ErrBudget refusal")
		}
		if _, err := os.Stat(filepath.Join(root, id('a'), reserveName)); err != nil {
			t.Errorf(".reserve should not be unlinked on pre-check ErrBudget refusal: %v", err)
		}
		for _, name := range []string{partialName, reportName} {
			if _, err := os.Stat(filepath.Join(root, id('a'), name)); err == nil {
				t.Errorf("%s left on disk after ErrBudget refusal", name)
			}
		}
	})

	t.Run("trailing audit allowance missing does not leave orphaned report.json", func(t *testing.T) {
		root := rootDir(t)
		r := create(t, root, id('b'))
		must(t, unix.Unlinkat(int(r.dir.Fd()), reserveName, 0))
		r.reserved = false
		rep := report(id('b'))
		bodyLen, err := encodedReportLen(r, rep)
		must(t, err)
		// Fits bodyLen + one audit.MaxLine (so report-publishing + rename would have
		// occurred without the 2*audit.MaxLine pre-check), but cannot fit run-end.
		r.limits.disk = r.diskUsed() + bodyLen + audit.MaxLine
		if _, err := r.Publish(rep); !errors.Is(err, ErrBudget) {
			t.Fatalf("Publish: got %v, want ErrBudget", err)
		}
		for _, name := range []string{partialName, reportName} {
			if _, err := os.Stat(filepath.Join(root, id('b'), name)); err == nil {
				t.Errorf("%s created/left orphaned despite ErrBudget", name)
			}
		}
	})
}

func TestPublishAbandonUnchargesWrittenAfterWrittenCharged(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, r *Run){
		"report-publishing write fails": func(t *testing.T, _ *Run) {
			oldCrash, oldWrite := crash, writeFile
			t.Cleanup(func() { crash, writeFile = oldCrash, oldWrite })
			armed := false
			crash = func(stage string) {
				if stage == "written-charged" {
					armed = true
				}
			}
			writeFile = func(f *os.File, p []byte) (int, error) {
				if armed && filepath.Base(f.Name()) == auditName {
					return 0, unix.EIO
				}
				return oldWrite(f, p)
			}
		},
		"rename fails": func(t *testing.T, _ *Run) {
			oldRename := renameNoReplace
			t.Cleanup(func() { renameNoReplace = oldRename })
			renameNoReplace = func(int, string, string) error { return unix.EIO }
		},
		"run failed before cutoff": func(t *testing.T, r *Run) {
			oldCrash := crash
			t.Cleanup(func() { crash = oldCrash })
			crash = func(stage string) {
				if stage == "written-charged" {
					r.fail(ErrWrite)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := rootDir(t)
			r := create(t, root, id('a'))
			must(t, r.AddEvidence(evidence(t, "v=spf1 -all")))
			baselineWritten := r.written
			setup(t, r)

			if _, err := r.Publish(report(id('a'))); err == nil {
				t.Fatal("Publish unexpectedly succeeded")
			}
			if _, err := os.Stat(filepath.Join(root, id('a'), partialName)); err == nil {
				t.Errorf("%s remained after abandon", partialName)
			}
			if r.written != baselineWritten {
				t.Errorf("r.written = %d after abandon, want %d", r.written, baselineWritten)
			}
			if gap := dirBytes(t, filepath.Join(root, id('a'))) - r.diskUsed(); gap != 0 {
				t.Errorf("disk accounting gap = %d bytes, want 0", gap)
			}
		})
	}

	// Failure before written-charged must not underflow r.written.
	root := rootDir(t)
	r := create(t, root, id('b'))
	must(t, r.AddEvidence(evidence(t, "v=spf1 -all")))
	baselineWritten := r.written
	oldWrite := writeFile
	t.Cleanup(func() { writeFile = oldWrite })
	writeFile = func(f *os.File, p []byte) (int, error) {
		if filepath.Base(f.Name()) == partialName {
			return 0, unix.EIO
		}
		return oldWrite(f, p)
	}
	if _, err := r.Publish(report(id('b'))); err == nil {
		t.Fatal("Publish unexpectedly succeeded")
	}
	if r.written != baselineWritten {
		t.Errorf("r.written = %d after pre-charge abandon, want %d", r.written, baselineWritten)
	}
}

func TestInspectPreservesOpenDirErrors(t *testing.T) {
	t.Run("ErrNotFound", func(t *testing.T) {
		root := rootDir(t)
		must(t, os.Mkdir(root, 0o700))
		if _, err := Inspect(root, id('a')); !errors.Is(err, safefile.ErrNotFound) {
			t.Fatalf("got %v, want safefile.ErrNotFound", err)
		}
	})

	t.Run("ErrSymlink", func(t *testing.T) {
		root := rootDir(t)
		must(t, os.Mkdir(root, 0o700))
		target := filepath.Join(filepath.Dir(root), "target")
		must(t, os.Mkdir(target, 0o700))
		must(t, os.Symlink(target, filepath.Join(root, id('a'))))
		if _, err := Inspect(root, id('a')); !errors.Is(err, safefile.ErrSymlink) {
			t.Fatalf("got %v, want safefile.ErrSymlink", err)
		}
	})

	t.Run("ErrUntrustedDir", func(t *testing.T) {
		root := rootDir(t)
		must(t, os.Mkdir(root, 0o700))
		dir := filepath.Join(root, id('a'))
		must(t, os.Mkdir(dir, 0o700))
		must(t, os.Chmod(dir, 0o777))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if _, err := Inspect(root, id('a')); !errors.Is(err, safefile.ErrUntrustedDir) {
			t.Fatalf("got %v, want safefile.ErrUntrustedDir", err)
		}
	})

	t.Run("ErrNotDirectory", func(t *testing.T) {
		root := rootDir(t)
		must(t, os.Mkdir(root, 0o700))
		must(t, os.WriteFile(filepath.Join(root, id('a')), []byte("x"), 0o600))
		if _, err := Inspect(root, id('a')); !errors.Is(err, safefile.ErrNotDirectory) {
			t.Fatalf("got %v, want safefile.ErrNotDirectory", err)
		}
	})
}

func TestOmittedEvidenceReportsOmittedCount(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	r.limits.evidence = 10
	if got := r.OmittedEvidence(); got != 0 {
		t.Fatalf("initial OmittedEvidence = %d, want 0", got)
	}
	for want := 1; want <= 2; want++ {
		if err := r.AddEvidence(evidence(t, strings.Repeat("v", 50))); !errors.Is(err, ErrEvidenceLimit) {
			t.Fatalf("AddEvidence #%d: got %v, want ErrEvidenceLimit", want, err)
		}
		if got := r.OmittedEvidence(); got != want {
			t.Fatalf("OmittedEvidence after #%d = %d, want %d", want, got, want)
		}
	}
	rep := report(id('a'))
	rep.Omitted.Evidence = 1
	if _, err := r.Publish(rep); !errors.Is(err, findings.ErrReport) {
		t.Fatalf("Publish with underreported omitted count: got %v, want findings.ErrReport", err)
	}
	rep.Execution, rep.Outcome, rep.Omitted.Evidence = "incomplete", "undetermined", r.OmittedEvidence()
	if _, err := r.Publish(rep); err != nil {
		t.Fatalf("Publish with matching omitted count: %v", err)
	}
}
