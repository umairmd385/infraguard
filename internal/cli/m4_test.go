//go:build linux && !infraguard_testchecks

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
)

func TestRepositoryValidatePlanAndAuditEndToEnd(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "repo.yaml")
	cfg := `version: 1
project: {name: repo-e2e, environment: test}
scope: {repositories: [./app]}
assessment: {activity: repository, network: offline, modules: [repo-secrets]}
reporting: {output_directory: ./reports}
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	e := env(nil)
	code, out, diag := run(e, "validate", "--config", cfgPath)
	if code != ExitOK || !strings.Contains(out, "activity=repository network=offline") {
		t.Fatalf("repo validate failed: code=%d out=%s diag=%s", code, out, diag)
	}
	code, out, diag = run(e, "plan", "--config", cfgPath)
	if code != ExitOK || !strings.Contains(out, "check repo.secrets ") || !strings.Contains(out, "target repository ") {
		t.Fatalf("repo plan failed: code=%d out=%s diag=%s", code, out, diag)
	}
	// Run full audit on ext4: unbundled gitleaks returns SKIPPED binary_unavailable -> ExitIncomplete with valid published report.
	code, out, diag = run(e, "audit", "--config", cfgPath)
	if code != engine.ExitIncomplete {
		t.Fatalf("repo audit exit=%d, want %d; out=%s diag=%s", code, engine.ExitIncomplete, out, diag)
	}
	repBytes := readLatestReport(t, filepath.Join(dir, "reports"))
	rep, err := findings.Decode(repBytes)
	if err != nil {
		t.Fatalf("decode repo report: %v", err)
	}
	if rep.Activity != "repository" || len(rep.Checks) != 1 || rep.Checks[0].ID != "repo.secrets" ||
		rep.Checks[0].State != findings.Skipped || rep.Checks[0].Reason != "binary_unavailable" {
		t.Fatalf("unexpected repo report: %+v", rep)
	}
}

func TestActiveGrantActivityValidationAndPlan(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	docBytes := []byte("approval doc")
	sum := sha256.Sum256(docBytes)
	if err := os.WriteFile(filepath.Join(dir, "doc.pdf"), docBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	grants := `version: 1
grants:
  - id: GR-ACT-1
    activity: active
    network: public
    assets: [api.example.com]
    cidrs: [93.184.216.0/24]
    ports: [443]
    activities: [port-scan-tcp-connect]
    verification_token: tokentokentokentoken123
    not_before: ` + now.Add(-time.Hour).Format("2006-01-02T15:04:05Z") + `
    not_after: ` + now.Add(24*time.Hour).Format("2006-01-02T15:04:05Z") + `
    approved_by: "secops"
    reference: "T-1"
    document: doc.pdf
    document_sha256: ` + hex.EncodeToString(sum[:]) + `
    provider_terms_acknowledged: true
`
	if err := os.WriteFile(filepath.Join(dir, "grants.yaml"), []byte(grants), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Grant allows port-scan only -> requesting vuln-check fails with ExitUnauthorized (grant activity test).
	badCfg := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badCfg, []byte(`version: 1
project: {name: act-bad, environment: test}
scope: {domains: [api.example.com]}
assessment: {activity: active, network: public, modules: [vuln-check]}
authorization: {grants_file: grants.yaml, grant_id: GR-ACT-1}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(env(nil), "validate", "--config", badCfg); code != ExitUnauthorized {
		t.Fatalf("ungranted active module expected ExitUnauthorized (%d), got %d", ExitUnauthorized, code)
	}

	// 2. Grant allows port-scan -> validate and plan succeed and advertise control-proof blocker.
	okCfg := filepath.Join(dir, "ok.yaml")
	if err := os.WriteFile(okCfg, []byte(`version: 1
project: {name: act-ok, environment: test}
scope: {domains: [api.example.com]}
assessment: {activity: active, network: public, modules: [port-scan]}
authorization: {grants_file: grants.yaml, grant_id: GR-ACT-1}
dns: {resolver: "192.0.2.1:53"}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(env(nil), "plan", "--config", okCfg)
	if code != ExitOK || !strings.Contains(out, "check active.port-scan api.example.com optional") ||
		!strings.Contains(out, "live DNS TXT control verification") {
		t.Fatalf("active plan failed: code=%d out=%s diag=%s", code, out, diag)
	}
}

type mockDNSZone struct {
	mu   sync.RWMutex
	recs map[string][]dns.RR
}

func startMockDNS(t *testing.T) (string, *mockDNSZone) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	z := &mockDNSZone{recs: map[string][]dns.RR{}}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			if len(r.Question) > 0 {
				q := r.Question[0]
				z.mu.RLock()
				m.Answer = append(m.Answer, z.recs[q.Name+" "+dns.TypeToString[q.Qtype]]...)
				z.mu.RUnlock()
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), z
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func readLatestReport(t *testing.T, reportsDir string) []byte {
	t.Helper()
	var latest string
	_ = filepath.WalkDir(reportsDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), "report.json") {
			latest = p
		}
		return nil
	})
	if latest == "" {
		t.Fatalf("no report.json found under %s", reportsDir)
	}
	b, err := os.ReadFile(latest)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestActiveAuditEndToEndControlProofEnforcement(t *testing.T) {
	dnsAddr, z := startMockDNS(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	docBytes := []byte("approval doc")
	sum := sha256.Sum256(docBytes)
	if err := os.WriteFile(filepath.Join(dir, "doc.pdf"), docBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	const tok = "ACTIVE_SECRET_VERIFY_TOKEN_XYZ"
	now := time.Now().UTC()
	grants := `version: 1
grants:
  - id: GR-ACT-E2E
    activity: active
    network: public
    assets: [api.example.com]
    cidrs: [93.184.216.0/24]
    ports: [443]
    activities: [port-scan-tcp-connect]
    verification_token: ` + tok + `
    not_before: ` + now.Add(-time.Hour).Format("2006-01-02T15:04:05Z") + `
    not_after: ` + now.Add(24*time.Hour).Format("2006-01-02T15:04:05Z") + `
    approved_by: "secops"
    reference: "T-2"
    document: doc.pdf
    document_sha256: ` + hex.EncodeToString(sum[:]) + `
    provider_terms_acknowledged: true
`
	if err := os.WriteFile(filepath.Join(dir, "grants.yaml"), []byte(grants), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "active.yaml")
	if err := os.WriteFile(cfgPath, []byte(`version: 1
project: {name: act-e2e, environment: test}
scope: {domains: [api.example.com]}
assessment: {activity: active, network: public, modules: [port-scan], dns_timeout: 1s}
authorization: {grants_file: grants.yaml, grant_id: GR-ACT-E2E}
dns: {resolver: "`+dnsAddr+`"}
reporting: {output_directory: ./reports}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Missing TXT control proof refuses active execution and reports control_proof_failed.
	z.mu.Lock()
	z.recs = map[string][]dns.RR{
		"_infraguard.api.example.com. TXT": {mustRR(t, `_infraguard.api.example.com. 60 IN TXT "wrong"`)},
		"api.example.com. A":               {mustRR(t, `api.example.com. 60 IN A 93.184.216.34`)},
	}
	z.mu.Unlock()
	code, out, diag := run(env(nil), "audit", "--config", cfgPath)
	if code != engine.ExitIncomplete {
		t.Fatalf("missing txt audit exit=%d, want %d; out=%s diag=%s", code, engine.ExitIncomplete, out, diag)
	}
	rep, err := findings.Decode(readLatestReport(t, filepath.Join(dir, "reports")))
	if err != nil || len(rep.Checks) != 1 || rep.Checks[0].State != findings.Error || rep.Checks[0].Reason != "control_proof_failed" {
		t.Fatalf("missing txt report=%+v err=%v", rep.Checks, err)
	}
	if strings.Contains(out+diag, tok) {
		t.Fatalf("verification token leaked in output/diag")
	}
	_ = os.RemoveAll(filepath.Join(dir, "reports"))

	// 2. Valid TXT proof + IP outside grant CIDR (198.51.100.10) fails CIDR pinning -> control_proof_failed.
	z.mu.Lock()
	z.recs = map[string][]dns.RR{
		"_infraguard.api.example.com. TXT": {mustRR(t, `_infraguard.api.example.com. 60 IN TXT "infraguard-verify=`+tok+`"`)},
		"api.example.com. A":               {mustRR(t, `api.example.com. 60 IN A 198.51.100.10`)},
	}
	z.mu.Unlock()
	code, _, _ = run(env(nil), "audit", "--config", cfgPath)
	if code != engine.ExitIncomplete {
		t.Fatalf("out-of-cidr audit exit=%d, want %d", code, engine.ExitIncomplete)
	}
	rep, err = findings.Decode(readLatestReport(t, filepath.Join(dir, "reports")))
	if err != nil || len(rep.Checks) != 1 || rep.Checks[0].Reason != "control_proof_failed" {
		t.Fatalf("out-of-cidr report=%+v err=%v", rep.Checks, err)
	}
	_ = os.RemoveAll(filepath.Join(dir, "reports"))

	// 3. Valid TXT proof + IP inside grant CIDR -> passes control proof and executes active adapter (SKIPPED: no reviewed invocation).
	z.mu.Lock()
	z.recs["api.example.com. A"] = []dns.RR{mustRR(t, `api.example.com. 60 IN A 93.184.216.34`)}
	z.mu.Unlock()
	code, out, diag = run(env(nil), "audit", "--config", cfgPath)
	if code != engine.ExitIncomplete {
		t.Fatalf("valid active audit exit=%d, want %d; out=%s diag=%s", code, engine.ExitIncomplete, out, diag)
	}
	repBytes := readLatestReport(t, filepath.Join(dir, "reports"))
	rep, err = findings.Decode(repBytes)
	var auditLines []string
	_ = filepath.WalkDir(filepath.Join(dir, "reports"), func(p string, d os.DirEntry, werr error) error {
		if werr == nil && !d.IsDir() && strings.Contains(d.Name(), "audit") {
			if b, rerr := os.ReadFile(p); rerr == nil {
				auditLines = append(auditLines, string(b))
			}
		}
		return nil
	})
	if err != nil || len(rep.Checks) != 1 || rep.Checks[0].State != findings.Skipped || rep.Checks[0].Reason != "proxy_path_unproven" {
		t.Fatalf("valid active report=%+v err=%v out=%s diag=%s audit=%v", rep.Checks, err, out, diag, auditLines)
	}
	auditText := strings.Join(auditLines, "\n")
	if !strings.Contains(auditText, `"control_proof"`) || !strings.Contains(auditText, `"verified"`) {
		t.Fatalf("expected verified control_proof audit record, got %s", auditText)
	}
	if strings.Contains(auditText, `"operation":"active:egress"`) {
		t.Fatalf("a proxy was started for a check that cannot run: %s", auditText)
	}
	if strings.Contains(out+diag+string(repBytes)+auditText, tok) {
		t.Fatalf("verification token leaked in active audit output, report, or audit ledger")
	}
}

// stubProxy marks its check only as it closes, as connections still queued do.
type stubProxy struct {
	served         int64
	pending        bool
	closed, marked bool
}

func (p *stubProxy) Close()           { p.closed, p.marked = true, p.marked || p.pending }
func (p *stubProxy) Served() int64    { return p.served }
func (p *stubProxy) unfinished() bool { return p.marked }

// A scanner cannot tell a connection its proxy turned away from a closed port.
func TestScannerResultIsBoundedByWhatItsProxyDid(t *testing.T) {
	check := func(s findings.State) findings.Check {
		return findings.Check{ID: "active.port-scan", Version: "1", State: s, Completeness: findings.Complete}
	}
	for name, p := range map[string]*stubProxy{
		"turned away":  {served: 1, marked: true},
		"still queued": {served: 1, pending: true}, // known only once the proxy is closed
		"never used":   {},
	} {
		got := judge(check(findings.Pass), p.unfinished, p)
		if got.State != findings.Error || got.Reason != "failed" || got.Completeness != "" || !p.closed {
			t.Errorf("%s: pass became %+v", name, got)
		}
		got = judge(check(findings.Warning), p.unfinished, p)
		if got.State != findings.Warning || got.Completeness != findings.Partial || got.Reason != "scanner_limit_reached" {
			t.Errorf("%s: warning became %+v", name, got)
		}
		skipped := findings.Check{ID: "active.port-scan", State: findings.Skipped, Reason: "binary_unavailable"}
		if got := judge(skipped, p.unfinished, p); got.State != skipped.State || got.Reason != skipped.Reason {
			t.Errorf("%s: skipped became %+v", name, got)
		}
	}
	p := &stubProxy{served: 1}
	if got := judge(check(findings.Pass), p.unfinished, p); got.State != findings.Pass || got.Completeness != findings.Complete || !p.closed {
		t.Errorf("a finished pass became %+v", got)
	}
	if got := judge(check(findings.Pass), p.unfinished, nil); got.State != findings.Error {
		t.Errorf("a pass without a proxy became %+v", got)
	}
}
