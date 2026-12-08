//go:build linux && !infraguard_testchecks

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.invalid/infraguard/internal/authz"
	"example.invalid/infraguard/internal/engine"
	"example.invalid/infraguard/internal/findings"
	"example.invalid/infraguard/internal/netguard"
	"example.invalid/infraguard/internal/planner"
	"example.invalid/infraguard/internal/store"
)

type stub func(context.Context) (engine.Result, error)

func (stub) Version() string                 { return "1" }
func (stub) Operations(name string) []string { return []string{"dns:" + name + ":A"} }
func (f stub) Run(ctx context.Context, _ netguard.Handle, _ string) (engine.Result, error) {
	return f(ctx)
}

func useChecks(t *testing.T, f stub) {
	t.Helper()
	old, oldDuring := checksFor, during
	t.Cleanup(func() { checksFor, during = old, oldDuring })
	checksFor = func(plan []planner.Check) map[string]engine.Check {
		out := map[string]engine.Check{}
		for _, c := range plan {
			out[c.ID] = f
		}
		return out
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
