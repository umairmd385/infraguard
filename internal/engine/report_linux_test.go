//go:build linux

// Assembly and publication over the real authorization, guard and store.
package engine_test

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/store"
)

// says is a check that sends nothing and claims what the test tells it to.
type says func(target string) engine.Result

func (says) Version() string                 { return "1" }
func (says) Operations(name string) []string { return []string{"dns:" + name + ":A"} }
func (f says) Run(_ context.Context, _ netguard.Handle, name string) (engine.Result, error) {
	r := f(name)
	r.Observations = []findings.Observation{{ID: name, Status: findings.Observed}}
	return r, nil
}

// itsName expects each check to observe its own target.
func itsName(c planner.Check) *engine.Scope {
	return &engine.Scope{Expected: []string{c.Target}, Verified: func(string) bool { return true }}
}

func pass(string) engine.Result { return engine.Result{State: findings.Pass} }

func (r *real) assemble(t *testing.T, check engine.Check) (findings.Report, engine.Summary) {
	t.Helper()
	s := &engine.Supervisor{Guard: r.guard, Concurrency: 1, CheckTimeout: 20 * time.Second, Expect: itsName}
	if check != nil {
		s.Checks = map[string]engine.Check{"dns.resolution": check}
	}
	start := time.Now()
	got, err := s.Run(r.run.Context(), resolutions(r.run))
	if err != nil {
		t.Fatal(err)
	}
	return engine.Assemble(r.run, got, "test-1", "linux/test", start, time.Now())
}

func (r *real) inspect(t *testing.T) store.Result {
	t.Helper()
	dir := filepath.Dir(r.ledger)
	got, err := store.Inspect(filepath.Dir(dir), filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPublishedReportVerifies(t *testing.T) {
	fail := func(name string) engine.Result {
		f, err := findings.New(findings.Input{CheckID: "dns.resolution", CheckVersion: "1",
			Asset: findings.Asset{Kind: "domain", Name: name}, Key: "k", State: findings.Fail,
			Severity: "high", Confidence: "high", Title: "t", Remediation: findings.Remediation{General: "g"}})
		if err != nil {
			t.Fatal(err)
		}
		return engine.Result{State: findings.Fail, Findings: []findings.Finding{f}}
	}
	for _, c := range []struct {
		name               string
		check              engine.Check
		execution, outcome string
		found              int
	}{
		{"nothing implemented", nil, "incomplete", "undetermined", 0},
		{"all pass", says(pass), "complete", "no_findings", 0},
		{"all fail", says(fail), "complete", "findings", 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := open(t, time.Now().Add(time.Hour))
			report, summary := r.assemble(t, c.check)
			// What the guard used is recorded by the guard, not by the caller.
			report.Resolver, report.TrustStore = "192.0.2.9:53", "other"
			evidence, err := findings.NewEvidence("dns_record", map[string]string{"name": "a.example.com"}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := r.guard.AddEvidence(evidence); err != nil {
				t.Fatal(err)
			}
			digest, err := r.guard.Publish(report)
			if err != nil {
				t.Fatal(err)
			}
			got := r.inspect(t)
			if !got.Published || got.Digest != digest {
				t.Fatalf("not verified: %s", got.Reason)
			}
			p := got.Report
			if p.Execution != c.execution || p.Outcome != c.outcome || len(p.Findings) != c.found || len(p.Checks) != 3 ||
				summary.Execution != c.execution || summary.Outcome != c.outcome || p.Coverage != summary.Coverage {
				t.Errorf("%s %s findings=%d checks=%d summary=%+v", p.Execution, p.Outcome, len(p.Findings), len(p.Checks), summary)
			}
			if p.Resolver != r.guard.Resolver().String() || !findings.ValidTrustSource(p.TrustStore) || len(p.TrustStoreSHA256) != 64 {
				t.Errorf("resolver %q trust store %q %q", p.Resolver, p.TrustStore, p.TrustStoreSHA256)
			}
			if p.RunID != r.run.RunID() || p.Activity != "baseline" || p.Network != "private" ||
				len(p.Modules) != 1 || len(p.NotAssessed) != 3 || p.Digests["config"] == "" ||
				p.Policy.FailOn != "high" || p.Policy.MinConclusiveRatio != 0.8 ||
				p.ToolVersion != "test-1" || p.Platform != "linux/test" {
				t.Errorf("envelope %+v", p)
			}
		})
	}
}

// With the whole catalogue planned and one check implemented and passing, the
// report claims nothing for the rest.
func TestOneImplementedCheckIsNotSuccess(t *testing.T) {
	r := open(t, time.Now().Add(time.Hour))
	s := &engine.Supervisor{Guard: r.guard, Concurrency: 1, CheckTimeout: 20 * time.Second, Expect: itsName,
		Checks: map[string]engine.Check{"dns.resolution": says(pass)}}
	got, err := s.Run(r.run.Context(), planner.Build(r.run).Checks)
	if err != nil {
		t.Fatal(err)
	}
	report, summary := engine.Assemble(r.run, got, "test-1", "linux/test", time.Now(), time.Now())
	count := map[string]int{}
	for _, c := range report.Checks {
		count[string(c.State)+" "+c.Reason]++
	}
	if len(report.Checks) != 12 || count["PASS "] != 3 || count["SKIPPED not_implemented"] != 9 ||
		summary.Execution != "incomplete" || summary.Outcome != "undetermined" || summary.Coverage.Status != "insufficient" ||
		engine.ExitCode(summary, nil, report.Policy, false) == 0 {
		t.Fatalf("%v %+v", count, summary)
	}
}

// A run revoked after its checks finished, before anything has noticed, cannot
// be published as complete. It can be published as aborted.
func TestRevocationBeforePublicationRefusesACompleteReport(t *testing.T) {
	r := open(t, time.Now().Add(time.Hour))
	report, _ := r.assemble(t, says(pass))
	if err := os.WriteFile(r.config, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.guard.Publish(report); !errors.Is(err, store.ErrNotComplete) {
		t.Fatalf("complete report: %v", err)
	}
	aborted, summary := engine.Assemble(r.run, engine.Results{Checks: report.Checks, Aborted: true},
		"test-1", "linux/test", report.Start, report.End)
	if _, err := r.guard.Publish(aborted); err != nil {
		t.Fatal(err)
	}
	if got := r.inspect(t); !got.Published || got.Succeeded() || summary.Execution != "aborted" || got.Report.Outcome != "undetermined" {
		t.Errorf("%+v %+v", got.Report, summary)
	}
}

// With storage that cannot grow, there is no report.
func TestStorageFailureLeavesNoReport(t *testing.T) {
	signal.Ignore(syscall.SIGXFSZ)
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	restore := func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) }
	defer restore()
	r := open(t, time.Now().Add(time.Hour))
	report, _ := r.assemble(t, says(pass))
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 100, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	_, err := r.guard.Publish(report)
	restore()
	if err == nil {
		t.Fatal("published")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(r.ledger), "report.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("report.json: %v", err)
	}
}

// The coverage threshold is the run's, whatever the results carried.
func TestCoverageThresholdComesFromTheRunsPolicy(t *testing.T) {
	r := open(t, time.Now().Add(time.Hour))
	checks := []findings.Check{
		{ID: "x", Target: "a.example.com", State: findings.Pass},
		{ID: "y", Target: "a.example.com", State: findings.Unknown},
	}
	report, summary := engine.Assemble(r.run, engine.Results{Checks: checks}, "t", "p", time.Now(), time.Now())
	if summary.Coverage.Status != "insufficient" || report.Coverage != summary.Coverage || report.Outcome != "undetermined" {
		t.Errorf("%+v", summary)
	}
}
