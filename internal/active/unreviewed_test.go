package active

import (
	"context"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

type countingRunner struct{ runs int }

func (r *countingRunner) Run(context.Context, sandbox.Spec) (sandbox.Result, error) {
	r.runs++
	return sandbox.Result{}, nil
}

// S19: only reviewed templates, no active attack; and no scan whose traffic is
// not shown to pass the proxy. Nothing provides any of that yet, so no active
// check may run, whatever the manifest says.
func TestChecksWithoutAReviewedInvocationNeverRun(t *testing.T) {
	want := map[string]struct{ activity, reason string }{
		"active.port-scan":         {"port-scan-tcp-connect", "proxy_path_unproven"},
		"active.service-detection": {"service-detection", "proxy_path_unproven"},
		"active.vuln-check":        {"vuln-check-reviewed", "templates_unreviewed"},
		"active.web-passive":       {"web-passive-scan", "passive_mode_unavailable"},
	}
	for check, w := range want {
		runner := &countingRunner{}
		req := Request{
			CheckID: check, Target: "example.com", GrantedActivities: []string{w.activity}, GrantPorts: []uint16{443},
			EgressSocket: "/run/egress.sock", Runner: runner,
		}
		out, ready := Preflight(req)
		if ready || out.Check.State != findings.Skipped || out.Check.Reason != w.reason {
			t.Errorf("%s: preflight = %v %s %q", check, ready, out.Check.State, out.Check.Reason)
		}
		out = Run(context.Background(), req)
		if out.Check.State != findings.Skipped || out.Check.Reason != w.reason || len(out.Findings) != 0 || runner.runs != 0 {
			t.Errorf("%s = %s %q after %d runs", check, out.Check.State, out.Check.Reason, runner.runs)
		}
		if commandLines[check] != nil {
			t.Errorf("%s still has a command line", check)
		}
	}
	for _, c := range planner.ActiveCatalogue() {
		if _, ok := want[c.ID]; !ok {
			t.Errorf("%s is not accounted for here", c.ID)
		}
	}
}

// Silence is not a result: the scanner may have reached nothing.
func TestEmptyScannerOutputIsNotAPass(t *testing.T) {
	for check, tool := range map[string]string{
		"active.port-scan": "nmap", "active.service-detection": "nmap",
		"active.vuln-check": "nuclei", "active.web-passive": "zap",
	} {
		for _, raw := range []string{"", " \n\t"} {
			out := parseOutput(check, tool, "example.com", "domain", nil, []byte(raw), []uint16{443})
			if out.Check.State != findings.Error || out.Check.Reason != "failed" {
				t.Errorf("%s %q = %s %q", check, raw, out.Check.State, out.Check.Reason)
			}
		}
	}
}
