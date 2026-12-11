//go:build infraguard_testchecks

// Checks that send nothing, so that the built command's exit codes and signal
// handling can be tested before any real check exists. Never built for release.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"example.invalid/infraguard/internal/authz"
	"example.invalid/infraguard/internal/engine"
	"example.invalid/infraguard/internal/findings"
	"example.invalid/infraguard/internal/netguard"
	"example.invalid/infraguard/internal/planner"
)

type testCheck struct{ id, mode string }

func (testCheck) Version() string                 { return "test" }
func (testCheck) Operations(name string) []string { return []string{"dns:" + name + ":A"} }
func (c testCheck) Run(ctx context.Context, _ netguard.Handle, target string) (engine.Result, error) {
	switch c.mode {
	case "pass":
		return engine.Result{State: findings.Pass, Observations: observed}, nil
	case "unknown":
		return engine.Result{State: findings.Unknown, Observations: observed}, nil
	case "panic":
		panic("test check")
	case "fail":
		f, err := findings.New(findings.Input{CheckID: c.id, CheckVersion: "test",
			Asset: findings.Asset{Kind: "domain", Name: target}, Key: "test", State: findings.Fail,
			Severity: "high", Confidence: "high", Title: "test", Remediation: findings.Remediation{General: "test"}})
		return engine.Result{State: findings.Fail, Findings: []findings.Finding{f}, Observations: observed}, err
	case "hang", "slow-publish":
		fmt.Fprintln(os.Stderr, "test check waiting")
		<-ctx.Done()
		return engine.Result{}, ctx.Err()
	}
	return engine.Result{}, errors.New("test check")
}

var observed = []findings.Observation{{ID: "fixture", Status: findings.Observed}}

func init() {
	// The fixture checks observe nothing real: their one member is a local one.
	expectFor = func(planner.Check) *engine.Scope {
		return &engine.Scope{Expected: []string{"fixture"}, Verified: func(string) bool { return true }}
	}
	mode := os.Getenv("INFRAGUARD_TEST_CHECK")
	checksFor = func(plan []planner.Check) map[string]engine.Check {
		out := map[string]engine.Check{}
		for _, c := range plan {
			out[c.ID] = testCheck{c.ID, mode}
		}
		return out
	}
	if mode == "slow-publish" {
		during = func(stage string, _ *authz.Run) {
			if stage == "before-publish" {
				time.Sleep(15 * time.Second)
			}
		}
	}
}
