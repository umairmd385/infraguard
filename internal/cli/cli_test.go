package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/platform"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/store"
)

const valid = `version: 1
project: {name: example-audit, environment: production}
scope: {domains: [example.com]}
assessment: {activity: baseline, network: public, modules: [dns, tls]}
`

func env(vars map[string]string) Env {
	ok := func() error { return nil }
	return Env{
		LookupEnv: func(k string) (string, bool) { v, found := vars[k]; return v, found },
		System:    platform.System{GOOS: "linux", GOARCH: "amd64", Openat2: ok, RenameNoReplace: ok, FileModes: ok},
		Open:      authz.Open,
		Clock:     authz.SystemClock(),
	}
}

func run(e Env, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb, e)
	return code, out.String(), errb.String()
}

func file(t *testing.T, body string) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExitCodes(t *testing.T) {
	good := file(t, valid)
	private := file(t, strings.Replace(valid, "network: public", "network: private", 1))
	bad := file(t, valid+"extra: 1\n")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"version"}, 0},
		{[]string{"help"}, 0},
		{[]string{"doctor"}, 0},
		{[]string{"validate", "--config", good}, 0},
		{[]string{"validate", "--config=" + good}, 0},
		{[]string{"validate", "--config", private}, 3},
		{[]string{"validate", "--config", bad}, 2},
		{[]string{"validate", "--config", good + ".none"}, 2},
		{nil, 2},
		{[]string{"validate"}, 2},
		{[]string{"validate", "--config"}, 2},
		{[]string{"validate", "--config="}, 2},
		{[]string{"validate", "--config", good, "--activity", "active"}, 2},
		{[]string{"version", "x"}, 2},
		{[]string{"doctor", "--fix"}, 2},
		{[]string{"audit", "--config", good, "--activity", "active"}, 2},
		{[]string{"plan"}, 2},
		{[]string{"plan", "--config", good}, 0},
		{[]string{"plan", "--config", private}, 3},
		{[]string{"plan", "--config", bad}, 2},
	} {
		if code, _, errs := run(env(nil), c.args...); code != c.want {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.want, errs)
		}
	}
}

func TestValidateDoesNotOverclaim(t *testing.T) {
	_, out, _ := run(env(nil), "validate", "--config", file(t, valid))
	for _, want := range []string{"configuration valid", "no grant required", "Not verified", "No assessment"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
	// A grant that cannot be established is never success.
	private := file(t, strings.Replace(valid, "network: public", "network: private", 1)+
		"authorization: {grants_file: g.yaml, grant_id: G1}\n")
	code, out, errs := run(env(nil), "validate", "--config", private)
	if code != 3 || out != "" || !strings.Contains(errs, "grants file") || strings.Contains(errs, "REDACTED") {
		t.Errorf("code %d, out %q, errs %q", code, out, errs)
	}
}

func TestEnvironmentRefusedBeforeAnyCommand(t *testing.T) { // N30
	for _, cmd := range [][]string{{"version"}, {"help"}, {"doctor"}, {"validate", "--config", "x"}} {
		e := env(map[string]string{"GODEBUG": "x"})
		e.Open = unread(t)
		if code, _, _ := run(e, cmd...); code != 6 {
			t.Errorf("GODEBUG %s: exit %d, want 6", cmd, code)
		}
	}
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		e := env(map[string]string{k: "/nonexistent/ca.pem"})
		if code, _, _ := run(e, "version"); code != 0 {
			t.Errorf("%s version: exit %d, want 0", k, code)
		}
	}
}

func TestDoctorStatesProbeScope(t *testing.T) { // M03
	_, out, _ := run(env(nil), "doctor")
	for _, want := range []string{"temporary directory only", "not qualified"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output lacks %q: %s", want, out)
		}
	}
}

func TestDoctorFailsClosed(t *testing.T) { // AT-24
	e := env(nil)
	e.System.GOOS = "darwin"
	if code, out, _ := run(e, "doctor"); code != 6 || !strings.Contains(out, "FAIL") {
		t.Errorf("exit %d: %s", code, out)
	}
}

func TestPanicBecomesExit1WithoutItsValue(t *testing.T) {
	e := env(nil)
	e.Open = func(context.Context, string, authz.Clock) (*authz.Run, error) { panic("SEEDSECRET") }
	code, out, errs := run(e, "validate", "--config", "x")
	if code != 1 || strings.Contains(out+errs, "SEEDSECRET") {
		t.Errorf("exit %d: %s%s", code, out, errs)
	}
}

func TestUsageErrorsPrecedeStartupRefusals(t *testing.T) { // M02
	e := env(map[string]string{"GODEBUG": "x"})
	e.System.GOOS = "darwin"
	for _, args := range [][]string{nil, {"bogus"}, {"validate"}, {"version", "x"}, {"audit"}} {
		if code, _, _ := run(e, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestValidateRefusesUnsupportedPlatforms(t *testing.T) { // H03
	for _, p := range [][2]string{{"linux", "386"}, {"linux", "riscv64"}, {"darwin", "arm64"}, {"windows", "amd64"}} {
		e := env(nil)
		e.System.GOOS, e.System.GOARCH = p[0], p[1]
		e.Open = unread(t)
		code, out, _ := run(e, "validate", "--config", "x")
		if code != 6 || out != "" {
			t.Errorf("%v: exit %d, out %q", p, code, out)
		}
		for _, cmd := range []string{"version", "help"} {
			if code, _, _ := run(e, cmd); code != 0 {
				t.Errorf("%v %s: exit %d", p, cmd, code)
			}
		}
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("no space") }

func TestOutputFailureIsNotSuccess(t *testing.T) { // H01
	good := file(t, valid)
	bad := file(t, valid+"extra: 1\n")
	unsupported := env(nil)
	unsupported.System.GOOS = "darwin"
	var sink bytes.Buffer
	for _, c := range []struct {
		name           string
		e              Env
		args           []string
		stdout, stderr bool // true: that stream fails
		want           int
	}{
		{"validate", env(nil), []string{"validate", "--config", good}, true, false, 1},
		{"version", env(nil), []string{"version"}, true, false, 1},
		{"doctor", env(nil), []string{"doctor"}, true, false, 1},
		{"help", env(nil), []string{"help"}, true, false, 1},
		{"both fail", env(nil), []string{"version"}, true, true, 1},
		{"doctor refusal keeps 6", unsupported, []string{"doctor"}, true, true, 6},
		{"invalid keeps 2", env(nil), []string{"validate", "--config", bad}, false, true, 2},
		{"unused stderr", env(nil), []string{"version"}, false, true, 0},
	} {
		var out, errs interface{ Write([]byte) (int, error) } = &sink, &sink
		if c.stdout {
			out = failing{}
		}
		if c.stderr {
			errs = failing{}
		}
		if code := Run(c.args, out, errs, c.e); code != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, code, c.want)
		}
	}
}

// granted writes a private configuration with a grant valid for one hour.
func granted(t *testing.T, notAfter time.Time, extra string) string {
	t.Helper()
	p := file(t, strings.Replace(valid, "network: public", "network: private", 1)+
		"authorization: {grants_file: g.yaml, grant_id: G1}\n")
	dir := filepath.Dir(p)
	const doc = "approved\n"
	stamp := func(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05Z") }
	grants := "version: 1\ngrants:\n  - id: G1\n    activity: baseline\n    network: private\n" +
		"    assets: [example.com]\n    cidrs: [10.1.0.0/24]\n    activities: [private-baseline]\n" +
		"    not_before: " + stamp(notAfter.Add(-2*time.Hour)) + "\n    not_after: " + stamp(notAfter) + "\n" +
		"    approved_by: SEEDPERSON\n    reference: SEEDREFERENCE\n    document: a.txt\n" +
		"    document_sha256: " + sha(doc) + "\n" + extra
	for name, body := range map[string]string{"g.yaml": grants, "a.txt": doc} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func TestValidateAndPlanReportAuthorizationAccurately(t *testing.T) {
	good := granted(t, time.Now().Add(time.Hour), "")
	for _, command := range []string{"validate", "plan"} {
		code, out, errs := run(env(nil), command, "--config", good)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", command, code, errs)
		}
		for _, want := range []string{
			"offline grant checks passed", "G1", "Not verified", "domain control", "destination",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s output lacks %q:\n%s", command, want, out)
			}
		}
		for _, banned := range []string{"SEEDPERSON", "SEEDREFERENCE", "REDACTED"} {
			if strings.Contains(out+errs, banned) {
				t.Errorf("%s prints %q", command, banned)
			}
		}
	}
	for name, c := range map[string]struct {
		path string
		want int
	}{
		"expired": {granted(t, time.Now().Add(-time.Minute), ""), 3},
		"revoked": {granted(t, time.Now().Add(time.Hour), "    revoked: true\n"), 3},
		"invalid": {granted(t, time.Now().Add(time.Hour), "    surprise: 1\n"), 2},
	} {
		for _, command := range []string{"validate", "plan"} {
			if code, out, errs := run(env(nil), command, "--config", c.path); code != c.want || out != "" {
				t.Errorf("%s %s: exit %d, out %q, errs %s", command, name, code, out, errs)
			}
		}
	}
}

func TestPlanOutput(t *testing.T) {
	code, out, errs := run(env(nil), "plan", "--config", file(t, valid))
	if code != 0 {
		t.Fatal(errs)
	}
	for _, want := range []string{
		"PLAN ONLY", "nothing was contacted", "target domain example.com",
		"check dns.resolution example.com mandatory", "check tls.certificate example.com mandatory",
		"limit run_timeout=15m0s", "policy fail_on=high", "digest config ",
		"authorization: no grant required",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	e := env(nil)
	e.System.GOOS = "darwin"
	if code, out, _ := run(e, "plan", "--config", "x"); code != 6 || out != "" {
		t.Errorf("unsupported platform: %d %q", code, out)
	}
	var sink bytes.Buffer
	if code := Run([]string{"plan", "--config", file(t, valid)}, failing{}, &sink, env(nil)); code != 1 {
		t.Errorf("failed output: %d", code)
	}
}

// CONFIG-SPECIFICATION: plan prints the effective configuration.
func TestPlanPrintsEffectiveConfiguration(t *testing.T) {
	path := file(t, strings.Replace(valid, "scope: {domains: [example.com]}",
		"scope: {domains: [example.com], dkim_selectors: {example.com: [s1, s2]}}", 1))
	code, out, errs := run(env(nil), "plan", "--config", path)
	if code != 0 {
		t.Fatal(errs)
	}
	for _, want := range []string{
		"project example-audit environment production",
		"dkim example.com s1,s2",
		"report directory " + filepath.Dir(path) + "/reports formats=json",
		"follow_redirects=false",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
}

func unread(t *testing.T) func(context.Context, string, authz.Clock) (*authz.Run, error) {
	return func(context.Context, string, authz.Clock) (*authz.Run, error) {
		t.Fatal("config was read")
		return nil, nil
	}
}

// M1B-M02: a limited selection is never presented as full coverage.
func TestCoverageStatement(t *testing.T) {
	one := file(t, strings.Replace(valid, "[dns, tls]", "[email]", 1))
	all := file(t, strings.Replace(valid, "[dns, tls]", "[dns, email, tls, http]", 1))
	for _, command := range []string{"validate", "plan"} {
		_, out, _ := run(env(nil), command, "--config", one)
		if !strings.Contains(out, "LIMITED selection") || !strings.Contains(out, "NOT assessed: dns,tls,http") {
			t.Errorf("%s, one module:\n%s", command, out)
		}
		_, out, _ = run(env(nil), command, "--config", all)
		if strings.Contains(out, "LIMITED") || !strings.Contains(out, "not comprehensive infrastructure coverage") {
			t.Errorf("%s, all modules:\n%s", command, out)
		}
	}
	_, out, _ := run(env(nil), "validate", "--config", one)
	if !strings.Contains(out, "point in time") {
		t.Errorf("validate does not state it is point in time:\n%s", out)
	}
	if strings.Contains(out, "implements no checks") {
		t.Errorf("validate falsely claims build implements no checks:\n%s", out)
	}

	hostAll := file(t, "version: 1\nproject: {name: h, environment: prod}\nscope: {hosts: [node-1]}\nassessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}\n")
	for _, command := range []string{"validate", "plan"} {
		code, hout, errs := run(env(nil), command, "--config", hostAll)
		if code != 0 {
			t.Fatalf("%s host failed: %d %s", command, code, errs)
		}
		if strings.Contains(hout, "baseline modules") || !strings.Contains(hout, "Docker and host posture modules") {
			t.Errorf("%s host coverage text wrong:\n%s", command, hout)
		}
		if command == "plan" && !strings.Contains(hout, "target host node-1") {
			t.Errorf("plan host missing target host line:\n%s", hout)
		}
	}
}

type movableClock struct {
	authz.Clock
	offset *time.Duration
}

func (c movableClock) Wall() time.Time     { return c.Clock.Wall().Add(*c.offset) }
func (c movableClock) Mono() time.Duration { return c.Clock.Mono() + *c.offset }

// A run that ends while output is being produced must not report success.
func TestOutputIsWithheldIfTheRunEndsWhileProducingIt(t *testing.T) {
	for _, command := range []string{"validate", "plan"} {
		for _, stage := range []string{"before-output", "after-output"} {
			for name, act := range map[string]func(r *authz.Run, path string, offset *time.Duration){
				"cancelled": func(r *authz.Run, _ string, _ *time.Duration) { r.Cancel() },
				"expired":   func(_ *authz.Run, _ string, offset *time.Duration) { *offset = 2 * time.Hour },
				"grant changed": func(_ *authz.Run, path string, _ *time.Duration) {
					p := filepath.Join(filepath.Dir(path), "g.yaml")
					body, err := os.ReadFile(p)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, append(body, "# edit\n"...), 0o600); err != nil {
						t.Fatal(err)
					}
				},
				"config changed": func(_ *authz.Run, path string, _ *time.Duration) {
					if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
						t.Fatal(err)
					}
				},
			} {
				path := granted(t, time.Now().Add(time.Hour), "")
				var offset time.Duration
				e := env(nil)
				e.Clock = movableClock{authz.SystemClock(), &offset}
				fired := false
				old := during
				during = func(at string, r *authz.Run) {
					if at == stage {
						fired = true
						act(r, path, &offset)
					}
				}
				code, out, errs := run(e, command, "--config", path)
				during = old
				if !fired || code != 3 || out != "" || !strings.Contains(errs, "no longer valid") {
					t.Errorf("%s %s %s: fired=%v exit=%d out=%q errs=%s", command, stage, name, fired, code, out, errs)
				}
			}
		}
	}
}

func TestNilLookupEnvFailsClosedWithExitUnmet(t *testing.T) {
	e := env(nil)
	e.LookupEnv = nil
	for _, args := range [][]string{{"version"}, {"help"}, {"doctor"}, {"validate", "--config", "x"}} {
		code, out, errs := run(e, args...)
		if code != ExitUnmet || out != "" || strings.Contains(errs, "panic") {
			t.Errorf("%v: code=%d out=%q errs=%q, want ExitUnmet without panic", args, code, out, errs)
		}
	}
	if code, _, _ := run(e, "bogus"); code != ExitInvalid {
		t.Errorf("bogus args with nil LookupEnv: code=%d, want ExitInvalid", code)
	}
}

func TestWatchSignalsWithNilExitDoesNotPanic(t *testing.T) {
	sigCh := make(chan os.Signal)
	e := Env{
		Signals: func() (<-chan os.Signal, func()) { return sigCh, func() {} },
		Exit:    nil,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var msgs []string
	stop := watchSignals(e, cancel, func(format string, args ...any) {
		msgs = append(msgs, format)
	})
	sigCh <- os.Interrupt
	<-ctx.Done()
	sigCh <- os.Interrupt
	stop()
	if len(msgs) != 1 {
		t.Errorf("msgs=%v, want 1 cancelling message", msgs)
	}
}

type panicAfterClock struct{ authz.Clock }

func (panicAfterClock) After(time.Duration) <-chan time.Time { panic("boom") }

func TestOpenFailureCodeMapping(t *testing.T) {
	cfg := file(t, valid)
	live, err := authz.Open(t.Context(), cfg, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(live.Cancel)

	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"ErrWrite", store.ErrWrite, ExitInternal},
		{"wrapped ErrWrite", fmt.Errorf("open: %w", store.ErrWrite), ExitInternal},
		{"ErrReplaced", store.ErrReplaced, ExitInternal},
		{"ErrRunID", store.ErrRunID, ExitInternal},
		{"ErrFilesystem", store.ErrFilesystem, ExitUnmet},
		{"ErrSpace", store.ErrSpace, ExitUnmet},
		{"ErrLocked", store.ErrLocked, ExitUnmet},
		{"ErrLock", store.ErrLock, ExitUnmet},
		{"safefile.ErrNotFound", safefile.ErrNotFound, ExitUnmet},
		{"safefile.ErrSymlink", safefile.ErrSymlink, ExitUnmet},
	} {
		if got := openFailureCode(live, tc.err); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}

	cancelled, err := authz.Open(t.Context(), cfg, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	cancelled.Cancel()
	if got := openFailureCode(cancelled, store.ErrWrite); got != ExitUnauthorized {
		t.Errorf("cancelled run: got %d, want %d", got, ExitUnauthorized)
	}

	panicked, err := authz.Open(t.Context(), cfg, panicAfterClock{authz.SystemClock()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(panicked.Cancel)
	panicked.Watch()
	if got := openFailureCode(panicked, context.Canceled); got != ExitInternal {
		t.Errorf("authz.ErrInternal: got %d, want %d", got, ExitInternal)
	}
}

func TestReportPlatformFallbackAndSummaryTruncation(t *testing.T) {
	if got := reportPlatform(platform.System{GOOS: "linux", GOARCH: "arm64"}); got != "linux/arm64" {
		t.Errorf("explicit platform: got %q", got)
	}
	if got := reportPlatform(platform.System{}); got != runtime.GOOS+"/"+runtime.GOARCH {
		t.Errorf("empty platform fallback: got %q", got)
	}

	cfg := file(t, valid)
	live, err := authz.Open(t.Context(), cfg, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(live.Cancel)

	f, err := findings.New(findings.Input{
		CheckID: "dns.resolution", CheckVersion: "1",
		Asset: findings.Asset{Kind: "domain", Name: "example.com"},
		Key:   "k", State: findings.Fail,
		Severity: "high", Confidence: "high",
		Title: "finding", Remediation: findings.Remediation{General: "fix"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := engine.Results{
		Checks: []findings.Check{
			{ID: "dns.resolution", Version: "1", Target: "example.com", State: findings.Fail,
				Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
				Observations: []findings.Observation{{ID: "one", Status: findings.Observed}}},
		},
		Findings: []findings.Finding{f},
	}
	// Simulate store.summary cutting down an oversized report.
	published := store.Result{
		Published: true,
		Report: &findings.Report{
			Execution: "incomplete",
			Outcome:   "findings",
			Coverage:  findings.Coverage{Status: "insufficient"},
			Omitted:   findings.Omitted{Findings: 1, Evidence: 16},
			Checks:    nil,
			Findings:  nil,
		},
	}
	p := published.Report
	summary := engine.Summary{Execution: p.Execution, Outcome: p.Outcome, Coverage: p.Coverage}
	cfgPolicy := live.Settings().Policy
	policy := findings.Policy{
		FailOn:              cfgPolicy.FailOn,
		FailOnMinConfidence: cfgPolicy.FailOnMinConfidence,
		MinConclusiveRatio:  cfgPolicy.MinConclusiveRatio,
	}
	code := engine.ExitCode(summary, got.Findings, policy, got.Internal)
	if code != engine.ExitFindings {
		t.Fatalf("exit code = %d, want %d", code, engine.ExitFindings)
	}

	var buf bytes.Buffer
	printSummary(output.New(&buf), live, summary, summaryResults(got, nil, published))
	out := buf.String()
	if !strings.Contains(out, "findings: 0, omitted: 1") {
		t.Errorf("summary did not print post-truncation findings/omitted counts:\n%s", out)
	}
	if !strings.Contains(out, "evidence items omitted: 16") {
		t.Errorf("summary did not say that evidence was left out:\n%s", out)
	}
	if strings.Contains(out, "checks FAIL:") {
		t.Errorf("summary printed pre-truncation check counts:\n%s", out)
	}
}
