//go:build linux

package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
)

// The writer must not publish what its own reader refuses. Validate does not
// bound a finding's reference count; Decode's token budget does.
func TestPublishRefusesWhatDecodeWouldReject(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	finding, err := findings.New(findings.Input{
		CheckID: "dns.resolution", CheckVersion: "1", Key: "k", State: findings.Warning,
		Asset: findings.Asset{Kind: "domain", Name: "a.example"}, Severity: "low", Confidence: "low",
		Title: "t", Remediation: findings.Remediation{General: "g"},
	})
	must(t, err)
	finding.References = make([]string, 4_100_000)
	rep := report(id('a'))
	rep.Checks[0].State, rep.Outcome, rep.Findings = findings.Warning, "findings", []findings.Finding{finding}
	must(t, rep.Validate()) // setup: the weaker check accepts it
	if _, err := r.Publish(rep); !errors.Is(err, findings.ErrReport) {
		t.Fatalf("published a report Decode rejects: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, id('a'), partialName)); err == nil {
		t.Error("partial file written")
	}
}

// R2-H02: after a short write the run may still publish an aborted report. The
// bytes on disk that accounting missed are at most that one write.
func TestShortWriteLeavesOnlyOneWriteUnaccounted(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	e := evidence(t, strings.Repeat("v ", 1000))
	old := writeFile
	t.Cleanup(func() { writeFile = old })
	short := 0
	writeFile = func(f *os.File, p []byte) (int, error) {
		if strings.HasPrefix(filepath.Base(f.Name()), "evidence-") {
			short = len(p) / 2
			return old(f, p[:short])
		}
		return old(f, p)
	}
	if err := r.AddEvidence(e); !errors.Is(err, ErrWrite) {
		t.Fatalf("short write: %v", err)
	}
	if _, err := r.Publish(report(id('a'))); !errors.Is(err, ErrNotComplete) {
		t.Fatalf("complete after short write: %v", err)
	}
	_, err := r.Publish(aborted(id('a')))
	must(t, err)
	var onDisk int64
	entries, err := os.ReadDir(filepath.Join(root, id('a')))
	must(t, err)
	for _, entry := range entries {
		info, err := entry.Info()
		must(t, err)
		onDisk += info.Size()
	}
	if gap := onDisk - r.diskUsed(); gap != int64(short) {
		t.Fatalf("unaccounted %d bytes, expected exactly the %d short bytes", gap, short)
	}
}

// R2-M02.
func TestOmissionCounterSaturates(t *testing.T) {
	r := create(t, rootDir(t), id('a'))
	r.limits.evidence, r.omitted = 0, math.MaxInt
	if err := r.AddEvidence(evidence(t, "x")); !errors.Is(err, ErrEvidenceLimit) || r.omitted != math.MaxInt {
		t.Fatalf("err=%v omitted=%d", err, r.omitted)
	}
}

// R2-M01: no record can land between the announcement and run-end.
func TestNoAuditRecordBetweenAnnouncementAndEnd(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	old := crash
	t.Cleanup(func() { crash = old })
	late := make(chan error, 1)
	crash = func(stage string) {
		if stage != "announced" {
			return
		}
		go func() { late <- r.Audit("error", map[string]string{"code": "late"}) }()
		select {
		case err := <-late:
			t.Errorf("audit ran during publication: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	_, err := r.Publish(report(id('a')))
	must(t, err)
	if err := <-late; !errors.Is(err, ErrPublished) {
		t.Fatalf("late audit: %v", err)
	}
	log, err := os.ReadFile(filepath.Join(root, id('a'), auditName))
	must(t, err)
	lines := strings.Split(strings.TrimSpace(string(log)), "\n")
	if len(lines) < 2 || !strings.Contains(lines[len(lines)-2], "report-publishing") || !strings.Contains(lines[len(lines)-1], "run-end") {
		t.Fatalf("ledger:\n%s", log)
	}
}

// R2-H01: the logical cutoff is the last cancellation check. A cancellation
// after it does not retract the report; the announcement's durability is a
// separate requirement, without which nothing counts.
func TestCancellationCutoffAndDurability(t *testing.T) {
	for name, c := range map[string]struct {
		failSync bool
		success  bool
	}{"cancel after cutoff": {false, true}, "cancel after cutoff, announcement not durable": {true, false}} {
		root := rootDir(t)
		ctx, cancel := context.WithCancel(context.Background())
		r, err := Create(ctx, root, id('a'), now)
		must(t, err)
		oldCrash, oldSync := crash, syncFile
		cut := false
		crash = func(stage string) {
			if stage == "cutoff" {
				cut = true
				cancel()
			}
		}
		syncFile = func(f *os.File) error {
			if cut && c.failSync && filepath.Base(f.Name()) == auditName {
				return unix.EIO
			}
			return oldSync(f)
		}
		_, pubErr := r.Publish(report(id('a')))
		crash, syncFile = oldCrash, oldSync
		_ = r.Close()
		if res := inspect(t, root, id('a')); !cut || res.Succeeded() != c.success || (pubErr == nil) != c.success {
			t.Errorf("%s: cut=%v succeeded=%v err=%v", name, cut, res.Succeeded(), pubErr)
		}
		cancel()
	}
}

// The largest supported combination through the whole lifecycle: build, collect,
// validate, publish (which decodes), inspect (which decodes again). Opt-in:
// INFRAGUARD_QUALIFY=1.
func TestQualifyFullReportLifecycle(t *testing.T) {
	if os.Getenv("INFRAGUARD_QUALIFY") != "1" {
		t.Skip("set INFRAGUARD_QUALIFY=1")
	}
	const checks = 30000
	// Two observations per finding fill almost the whole 32 MiB allowance.
	var ev []findings.Evidence
	for _, n := range []string{"a", "b"} {
		e, err := findings.NewEvidence("dns_record",
			map[string]string{"name": n, "type": "TXT", "value": strings.Repeat("v ", 4000)}, now())
		must(t, err)
		ev = append(ev, e)
	}
	rep := report(id('a'))
	rep.Checks = nil
	for i := range checks {
		rep.Checks = append(rep.Checks, findings.Check{ID: "dns.q", Version: "1",
			Target: fmt.Sprintf("h%d.example", i), State: findings.Pass})
	}
	var c findings.Collector
	for i := range findings.MaxFindings {
		f, err := findings.New(findings.Input{CheckID: "dns.q", CheckVersion: "1", Key: "k",
			Asset: findings.Asset{Kind: "domain", Name: fmt.Sprintf("h%d.example", i)},
			State: findings.Warning, Severity: "low", Confidence: "low", Title: "t",
			Remediation: findings.Remediation{General: "g"}, Evidence: ev})
		must(t, err)
		must(t, c.Add(f)) // every one of the maximum must be accepted
		rep.Checks[i].State = findings.Warning
	}
	rep.Findings, rep.Outcome = c.Findings(), "findings"
	rep.Coverage = findings.Coverage{Status: "sufficient", Conclusive: checks, Applicable: checks, Ratio: 1}
	var embedded int
	for _, f := range rep.Findings {
		embedded += f.EvidenceSize()
	}
	root := rootDir(t)
	r := create(t, root, id('a'))
	start := time.Now()
	_, err := r.Publish(rep)
	must(t, err)
	published := time.Since(start)
	must(t, r.Close())
	body, err := os.ReadFile(filepath.Join(root, id('a'), reportName))
	must(t, err)
	decoded, err := findings.Decode(body)
	must(t, err)
	start = time.Now()
	res := inspect(t, root, id('a'))
	t.Logf("checks=%d findings=%d embedded=%d (max %d) report=%d (max %d) publish=%s inspect=%s",
		len(decoded.Checks), len(decoded.Findings), embedded, findings.MaxEvidenceTotal, len(body),
		findings.MaxReport, published, time.Since(start))
	if !res.Succeeded() || len(decoded.Checks) != checks || len(decoded.Findings) != findings.MaxFindings ||
		embedded < findings.MaxEvidenceTotal*9/10 {
		t.Fatalf("succeeded=%v reason=%q embedded=%d", res.Succeeded(), res.Reason, embedded)
	}
}

// Bytes left by a short write or an unremovable partial file are not counted, so
// the disk budget alone could be exceeded by that much. With the production
// ceilings the budget is out of reach even so: this fails if a ceiling is ever
// raised enough to change that.
func TestCeilingsCannotReachTheDiskBudgetEvenWithLeftovers(t *testing.T) {
	const slack = maxEvidence * 4096      // one filesystem block per evidence file
	leftover := int64(findings.MaxReport) // one abandoned report that stayed
	worst := int64(findings.MaxEvidenceTotal) + findings.MaxReport + audit.MaxSize + reserveSize + slack + leftover
	if worst >= MaxDisk {
		t.Fatalf("worst case %d bytes can reach the %d byte budget", worst, int64(MaxDisk))
	}
}

// IG-R2-01: the summary's omission count saturates instead of wrapping.
func TestSummaryOmissionCountSaturates(t *testing.T) {
	rep := report(id('a'))
	rep.Omitted.Findings, rep.Findings = math.MaxInt, make([]findings.Finding, 2)
	if got := summary(rep); got.Omitted.Findings != math.MaxInt || got.Outcome != "findings" {
		t.Fatalf("omitted=%d outcome=%s", got.Omitted.Findings, got.Outcome)
	}
}
