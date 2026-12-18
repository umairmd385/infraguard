//go:build linux && !infraguard_testchecks

package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/store"
)

type stub func(context.Context) (engine.Result, error)

func (stub) Version() string                 { return "1" }
func (stub) Operations(name string) []string { return []string{"dns:" + name + ":A"} }
func (f stub) Run(ctx context.Context, _ netguard.Handle, _ string) (engine.Result, error) {
	r, err := f(ctx)
	if r.Observations == nil && findings.Verdict(r.State) {
		r.Observations = []findings.Observation{{ID: "one", Status: findings.Observed}}
	}
	return r, err
}

func useChecks(t *testing.T, f stub) {
	t.Helper()
	old, oldDuring, oldAudit, oldExpect := checksFor, during, duringAudit, expectFor
	t.Cleanup(func() { checksFor, during, duringAudit, expectFor = old, oldDuring, oldAudit, oldExpect })
	expectFor = func(planner.Check) *engine.Scope {
		return &engine.Scope{Expected: []string{"one"}, Verified: func(string) bool { return true }}
	}
	checksFor = func(s *engine.Supervisor, plan []planner.Check) {
		s.Checks = map[string]engine.Check{}
		for _, c := range plan {
			s.Checks[c.ID] = f
		}
	}
}

func passes(context.Context) (engine.Result, error) {
	return engine.Result{State: findings.Pass}, nil
}

func stored(t *testing.T, config, errs string) *findings.Report {
	t.Helper()
	if strings.Contains(errs, store.ErrFilesystem.Error()) {
		t.Skip("no qualified filesystem here")
	}
	root := filepath.Join(filepath.Dir(config), "reports")
	runs, err := os.ReadDir(root)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v: %s", len(runs), err, errs)
	}
	got, err := store.Inspect(root, runs[0].Name())
	if err != nil || !got.Published {
		t.Fatalf("%v %s: %s", err, got.Reason, errs)
	}
	return got.Report
}

// A run that ends while it is audited, or while its report is being written, is
// published as aborted, never as complete.
func TestAuditOfAnEndedRunIsAborted(t *testing.T) {
	for _, when := range []string{"run timeout", "revoked during a check", "revoked before publication", "revoked while publishing"} {
		t.Run(when, func(t *testing.T) {
			body := valid + "dns: {resolver: \"192.0.2.1:53\"}\n"
			if when == "run timeout" {
				body = strings.Replace(body, "network: public,", "network: public, run_timeout: 1s,", 1)
			}
			config := file(t, body)
			revoke := func() {
				if err := os.WriteFile(config, []byte("changed"), 0o600); err != nil {
					t.Error(err)
				}
			}
			switch when {
			case "run timeout":
				useChecks(t, func(ctx context.Context) (engine.Result, error) { <-ctx.Done(); return engine.Result{}, ctx.Err() })
			case "revoked during a check":
				useChecks(t, func(ctx context.Context) (engine.Result, error) {
					revoke()
					<-ctx.Done()
					return engine.Result{}, ctx.Err()
				})
			default:
				useChecks(t, passes)
				stage := map[string]string{"revoked before publication": "before-publish", "revoked while publishing": "publishing"}[when]
				during = func(s string, _ *authz.Run) {
					if s == stage {
						revoke()
					}
				}
			}
			code, out, errs := run(env(nil), "audit", "--config", config)
			got := stored(t, config, errs)
			if code != engine.ExitIncomplete || got.Execution != "aborted" || !strings.Contains(out, "execution: aborted") {
				t.Errorf("exit %d, %s: %s %s", code, got.Execution, out, errs)
			}
		})
	}
}

// A result that cannot be delivered is not success.
func TestAuditWithUnwritableOutputIsNotSuccess(t *testing.T) {
	useChecks(t, passes)
	config := file(t, valid+"dns: {resolver: \"192.0.2.1:53\"}\n")
	var errs strings.Builder
	code := Run([]string{"audit", "--config", config}, broken{}, &errs, env(nil))
	stored(t, config, errs.String())
	if code != ExitInternal {
		t.Errorf("exit %d: %s", code, errs.String())
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, os.ErrClosed }

// IG-M1D-F02: a signal or the run timeout that arrives after the report was
// assembled and before it is committed makes it an aborted report, whether it
// was assembled complete or incomplete.
func TestCancellationDuringPublicationIsAborted(t *testing.T) {
	for _, how := range []string{"SIGINT", "SIGTERM", "run timeout"} {
		for _, state := range []string{"complete", "incomplete"} {
			t.Run(how+" "+state, func(t *testing.T) {
				body := valid + "dns: {resolver: \"192.0.2.1:53\"}\n"
				if how == "run timeout" {
					body = strings.Replace(body, "network: public,", "network: public, run_timeout: 1s,", 1)
				}
				config := file(t, body)
				if state == "complete" {
					useChecks(t, passes)
				} else {
					useChecks(t, func(context.Context) (engine.Result, error) { return engine.Result{}, os.ErrInvalid })
				}
				// One processor makes the cancellation callback (if any) run only when
				// the publishing goroutine next blocks, which exposes forwarding that is
				// not synchronous.
				defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
				signals := make(chan os.Signal)
				e := env(nil)
				e.Signals = func() (<-chan os.Signal, func()) { return signals, func() {} }
				e.Exit = func(code int) { t.Errorf("the process was ended with %d", code) }
				// No sleeping: wait until the assessment context is cancelled, which is
				// the moment the cancellation has been handled, then publish at once.
				duringAudit = func(stage string, ctx context.Context) {
					if stage != "publishing" {
						return
					}
					if how != "run timeout" {
						sig := syscall.SIGINT
						if how == "SIGTERM" {
							sig = syscall.SIGTERM
						}
						signals <- sig
					}
					<-ctx.Done()
				}
				code, out, errs := run(e, "audit", "--config", config)
				got := stored(t, config, errs)
				if code != engine.ExitIncomplete || got.Execution != "aborted" || !strings.Contains(out, "execution: aborted") {
					t.Errorf("exit %d, %s: %s %s", code, got.Execution, out, errs)
				}
			})
		}
	}
}

// H1: a publication or inspect failure must always exit ExitInternal (1),
// even when the run itself produced ExitIncomplete (4) or ExitFindings (5).
func TestPublishFailureOverridesNonZeroExitCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   stub
	}{
		{
			name: "code 4 incomplete",
			fn:   func(context.Context) (engine.Result, error) { return engine.Result{}, os.ErrInvalid },
		},
		{
			name: "code 5 findings",
			fn: func(context.Context) (engine.Result, error) {
				f, err := findings.New(findings.Input{
					CheckID: "dns.resolution", CheckVersion: "1",
					Asset: findings.Asset{Kind: "domain", Name: "example.com"},
					Key:   "k", State: findings.Fail,
					Severity: "high", Confidence: "high",
					Title: "finding", Remediation: findings.Remediation{General: "fix"},
				})
				if err != nil {
					return engine.Result{}, err
				}
				return engine.Result{State: findings.Fail, Findings: []findings.Finding{f}}, nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := file(t, valid+"dns: {resolver: \"192.0.2.1:53\"}\n")
			useChecks(t, tc.fn)
			during = func(stage string, r *authz.Run) {
				if stage != "publishing" {
					return
				}
				// Removing audit.jsonl makes guard.Publish fail with store.ErrReplaced.
				if err := os.Remove(filepath.Join(filepath.Dir(config), "reports", r.RunID(), "audit.jsonl")); err != nil {
					t.Error(err)
				}
			}
			code, out, errs := run(env(nil), "audit", "--config", config)
			if strings.Contains(errs, store.ErrFilesystem.Error()) {
				t.Skip("no qualified filesystem here")
			}
			if code != ExitInternal || !strings.Contains(errs, "no verified report was written") || out != "" {
				t.Errorf("exit %d, want %d; out=%q; errs=%s", code, ExitInternal, out, errs)
			}
		})
	}
}

// L13: report.Platform comes from env.System, not runtime.GOOS/GOARCH directly.
func TestAuditUsesEnvSystemPlatform(t *testing.T) {
	useChecks(t, passes)
	config := file(t, valid+"dns: {resolver: \"192.0.2.1:53\"}\n")
	e := env(nil)
	e.System.GOOS, e.System.GOARCH = "linux", "arm64"
	code, _, errs := run(e, "audit", "--config", config)
	got := stored(t, config, errs)
	if code != ExitOK || got.Platform != "linux/arm64" {
		t.Errorf("code=%d platform=%q errs=%s", code, got.Platform, errs)
	}
}
