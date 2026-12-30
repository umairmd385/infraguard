package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	htmlreport "github.com/umairmd385/infraguard/internal/report"
)

func parseCorrelateFlags(args []string) (paths []string, format string, ok bool) {
	var raw string
	format = "text"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--reports" && i+1 < len(args) && raw == "":
			i++
			raw = args[i]
		case strings.HasPrefix(arg, "--reports=") && raw == "":
			raw = strings.TrimPrefix(arg, "--reports=")
		case arg == "--format" && i+1 < len(args) && format == "text":
			i++
			format = args[i]
		case strings.HasPrefix(arg, "--format="):
			format = strings.TrimPrefix(arg, "--format=")
		default:
			return nil, "", false
		}
	}
	if raw == "" || (format != "text" && format != "json") {
		return nil, "", false
	}
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, "", false
		}
		paths = append(paths, p)
	}
	return paths, format, len(paths) > 0
}

func runCorrelate(paths []string, format string, stdout io.Writer, diag *output.Sink, keys ...[]byte) int {
	reps := make([]findings.Report, 0, len(paths))
	var unverified, incomplete []string
	for i, p := range paths {
		rep, verified, code := readReportFile("correlate", p, diag, keys...)
		if code != ExitOK {
			return code
		}
		reps = append(reps, rep)
		name := fmt.Sprintf("reports[%d] run %s", i+1, rep.RunID)
		if !verified {
			unverified = append(unverified, name)
		}
		if htmlreport.SARIFIncomplete(rep) {
			incomplete = append(incomplete, fmt.Sprintf("%s: execution=%s coverage=%s", name, rep.Execution, rep.Coverage.Status))
		}
	}
	exit := ExitOK
	if len(incomplete) > 0 {
		diag.Line("correlate: warning: %d input report(s) incomplete; a chain missing here is not a risk that is absent", len(incomplete))
		exit = engine.ExitIncomplete
	}
	analysis := htmlreport.AnalyzeAttackPaths(reps)
	if format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			htmlreport.AttackPathAnalysis
			UnverifiedInputs []string `json:"unverified_inputs,omitempty"`
			IncompleteInputs []string `json:"incomplete_inputs,omitempty"`
		}{analysis, unverified, incomplete}); err != nil {
			diag.Line("internal error: output could not be written")
			return ExitInternal
		}
		return exit
	}

	out := output.New(stdout)
	out.Line("reports: %d, findings: %d, attack_chains: %d, chokepoints: %d",
		analysis.ReportsAnalyzed, analysis.FindingsAnalyzed, len(analysis.Chains), len(analysis.Chokepoints))
	for _, name := range unverified {
		out.Line("UNVERIFIED INPUT %s: not checked against an audit ledger", name)
	}
	for _, name := range incomplete {
		out.Line("INCOMPLETE INPUT %s: a missing chain is not an absent risk", name)
	}
	printAnalysis(out, analysis)
	if out.Err() != nil {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	return exit
}

// maxChokepoints is how many chokepoints are listed as text.
const maxChokepoints = 10

// printAnalysis prints the warnings, chains and chokepoints of an analysis.
func printAnalysis(out *output.Sink, a htmlreport.AttackPathAnalysis) {
	for _, w := range a.InjectionWarnings {
		out.Line("WARNING prompt_injection: %s", w)
	}
	for _, c := range a.Chains {
		out.Line("[%s] %s (%s) findings=%d accepted=%d", strings.ToUpper(c.Severity), c.Title, strings.Join(c.Layers, " -> "), len(c.EvidenceIDs), len(c.AcceptedIDs))
		out.Line("  fix: %s", c.Remediation)
	}
	for i, cp := range a.Chokepoints {
		if i >= maxChokepoints {
			out.Line("... %d more chokepoints omitted (use --format json for full list)", len(a.Chokepoints)-maxChokepoints)
			break
		}
		label := ""
		if cp.Accepted {
			label = " accepted"
		}
		out.Line("chokepoint %d [%s chains=%d%s] %s: %s", i+1, cp.Severity, cp.ChainsBroken, label, cp.Key, cp.Remediation)
	}
}
