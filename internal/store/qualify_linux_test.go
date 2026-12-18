//go:build linux

package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
)

// peakRSS reads the process high-water mark.
func peakRSS() string {
	b, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return "unknown"
}

// Opt-in measurement at the maximum findings and checks. Set
// INFRAGUARD_QUALIFY=1; add INFRAGUARD_REAL_FS=1 and TMPDIR on ext4.
func TestQualifyResourceLimits(t *testing.T) {
	if os.Getenv("INFRAGUARD_QUALIFY") != "1" {
		t.Skip("set INFRAGUARD_QUALIFY=1")
	}
	root := rootDir(t)
	r := create(t, root, id('a'))

	start := time.Now()
	for i := range 2000 {
		if err := r.Audit("error", map[string]string{"code": fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("audit: 2000 durable records in %s", time.Since(start))

	start = time.Now()
	var items []findings.Evidence
	for i := range 4000 {
		e := evidence(t, fmt.Sprintf("%d %s", i, strings.Repeat("v ", 3000)))
		if err := r.AddEvidence(e); err != nil {
			t.Logf("evidence: limit after %d files: %v", i, err)
			break
		}
		if len(items) < 1 {
			items = append(items, e)
		}
	}
	t.Logf("evidence: %d files, %d bytes, in %s; omitted %d", r.count, r.evidenced, time.Since(start), r.omitted)

	var c findings.Collector
	rep := report(id('a'))
	rep.Checks = nil
	for i := range 30000 {
		rep.Checks = append(rep.Checks, findings.Check{ID: "dns.q", Version: "1",
			Target: fmt.Sprintf("h%d.example", i), State: findings.Pass})
	}
	for i := range findings.MaxFindings {
		f, err := findings.New(findings.Input{
			CheckID: "dns.q", CheckVersion: "1", Key: "k",
			Asset: findings.Asset{Kind: "domain", Name: fmt.Sprintf("h%d.example", i)},
			State: findings.Warning, Severity: "low", Confidence: "low",
			Title: strings.Repeat("t ", 100), Impact: strings.Repeat("i ", 1500),
			Remediation: findings.Remediation{General: strings.Repeat("r ", 1500)},
			// Not items: standalone evidence capture is already exercised
			// above (4000 files), and embedding the same evidence on every
			// one of up to MaxFindings findings on top of that would, since
			// M1E-H03, correctly exceed the single aggregate 32 MiB
			// evidence budget rather than silently relying on what used to
			// be two independent 32 MiB allowances.
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Add(f); err != nil {
			break
		}
		rep.Checks[i].State = findings.Warning
	}
	rep.Findings, rep.Omitted = c.Findings(), findings.Omitted{Evidence: r.omitted}
	rep.Coverage = findings.Coverage{Status: "sufficient", Conclusive: 30000, Applicable: 30000, Ratio: 1}
	rep.Outcome, rep.Execution = "findings", "incomplete"
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start = time.Now()
	if _, err := r.Publish(rep); err != nil {
		t.Fatal(err)
	}
	published := time.Since(start)
	runtime.ReadMemStats(&after)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, id('a'), reportName))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("report: %d findings, %d checks, %d bytes (limit %d); publish %s, %d MB allocated",
		len(rep.Findings), len(rep.Checks), info.Size(), findings.MaxReport, published,
		(after.TotalAlloc-before.TotalAlloc)>>20)
	start = time.Now()
	res := inspect(t, root, id('a'))
	t.Logf("inspect: complete=%v in %s; process peak RSS %s", res.Published, time.Since(start), peakRSS())
	if !res.Published || res.Succeeded() || info.Size() > findings.MaxReport || r.written > MaxDisk {
		t.Fatalf("complete=%v reason=%q", res.Published, res.Reason)
	}
}

// The shipped examples must stay readable by this code.
func TestShippedExamples(t *testing.T) {
	const dir = "../../docs/examples/"
	if out := os.Getenv("INFRAGUARD_WRITE_EXAMPLES"); out == "1" {
		writeExamples(t, dir)
	}
	body, err := os.ReadFile(dir + "report.json")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := findings.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := os.ReadFile(dir + "audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Verify(bytes.NewReader(ledger))
	if err != nil || !log.Ended || log.RunID != rep.RunID || len(rep.Findings) != 1 {
		t.Fatalf("%+v %v", log, err)
	}
}

func writeExamples(t *testing.T, dir string) {
	t.Helper()
	root := rootDir(t)
	r := create(t, root, id('e'))
	e, err := findings.NewEvidence("http_header",
		map[string]string{"name": "Server", "value": "example", "status": "200", "method": "GET", "path": "/"}, now())
	must(t, err)
	must(t, r.Audit("authorization", map[string]string{"decision": "allowed", "asset": "app.example.com"}))
	must(t, r.AddEvidence(e))
	f, err := findings.New(findings.Input{
		CheckID: "http.response", CheckVersion: "1", Key: "header:strict-transport-security",
		Asset: findings.Asset{Kind: "domain", Name: "app.example.com", ResolvedIPs: []string{"192.0.2.10"}},
		State: findings.Warning, Severity: "low", Confidence: "high",
		Title:        "EXAMPLE: Strict-Transport-Security not observed",
		Impact:       "Illustrative only; not a result from any system.",
		Remediation:  findings.Remediation{General: "Configure HSTS after validating HTTPS readiness."},
		Verification: "Repeat the check and confirm the header.",
		Evidence:     []findings.Evidence{e},
	})
	must(t, err)
	rep := report(id('e'))
	rep.ToolVersion, rep.Modules, rep.NotAssessed = "example", []string{"http"}, []string{"dns", "email", "tls"}
	rep.Checks = []findings.Check{{ID: "http.response", Version: "1", Target: "app.example.com", State: findings.Warning, Mandatory: true}}
	rep.Findings, rep.Outcome = []findings.Finding{f}, "findings"
	_, err = r.Publish(rep)
	must(t, err)
	must(t, r.Close())
	must(t, os.MkdirAll(dir, 0o755))
	for _, name := range []string{reportName, auditName, "evidence-000001.json"} {
		body, err := os.ReadFile(filepath.Join(root, id('e'), name))
		must(t, err)
		must(t, os.WriteFile(dir+name, body, 0o644))
	}
}
