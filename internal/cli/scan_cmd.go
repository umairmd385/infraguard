package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/scan"
)

// scanSeverities are the severities of a finding, most severe first.
var scanSeverities = []string{"critical", "high", "medium", "low", "info"}

// scanMinRatio is the coverage a scan needs; there is no configuration to
// lower or raise it, and zero would loosen the gate.
const scanMinRatio = 0.8

// scanFlags is a parsed scan command line.
type scanFlags struct {
	kinds                                  []scan.Kind
	snapshot, context, out, format, failOn string
	all                                    bool
	showScript                             scan.Kind
}

// parseScanFlags reads "scan KIND --snapshot FILE [--fail-on SEVERITY] [--all]".
func parseScanFlags(args []string) (scanFlags, bool) {
	var f scanFlags
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		var into *string
		switch name {
		case "--snapshot":
			into = &f.snapshot
		case "--fail-on":
			into = &f.failOn
		case "--all":
			if inline || f.all {
				return scanFlags{}, false
			}
			f.all = true
			continue
		default:
			k := scan.Kind(args[i])
			if k != scan.K8s && k != scan.AWS && k != scan.Host {
				return scanFlags{}, false
			}
			f.kinds = append(f.kinds, k)
			continue
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if value == "" || *into != "" {
			return scanFlags{}, false
		}
		*into = value
	}
	if f.failOn == "" {
		f.failOn = "high"
	}
	ok := len(f.kinds) == 1 && f.snapshot != "" &&
		(f.failOn == "never" || slices.Contains(scanSeverities, f.failOn))
	return f, ok
}

// runScan judges one collected snapshot. It writes no file, so it needs none of
// the protections a run does and works on any platform.
func runScan(f scanFlags, out, diag *output.Sink) int {
	raw, err := readSnapshot(f.snapshot)
	if err != nil {
		diag.Line("cannot read the snapshot: %s", err)
		return ExitInvalid
	}
	r, err := scan.Judge(f.kinds[0], raw)
	if err != nil {
		diag.Line("%s", err)
		return ExitInvalid
	}
	s := engine.Summarise(engine.Results{
		Checks: r.Checks, Findings: r.Findings, Omitted: r.Omitted, Internal: r.Internal,
		MinRatio:     scanMinRatio,
		InputDigests: map[string]string{"snapshot": r.SnapshotSHA256},
	})
	// An area that was not read is an incomplete scan, whatever the ratio says.
	if s.Execution == "complete" && slices.ContainsFunc(r.Checks, notChecked) {
		s.Execution = "incomplete"
	}
	renderScan(out, r, s, f.all)
	return engine.ExitCode(s, r.Findings,
		findings.Policy{FailOn: f.failOn, FailOnMinConfidence: "medium", MinConclusiveRatio: scanMinRatio}, r.Internal)
}

// readSnapshot reads at most one byte more than the largest snapshot, which the
// parser then refuses. The file is the user's own, wherever it lies.
func readSnapshot(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return nil, pe.Err // the path is not repeated
		}
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, infra.MaxSnapshot+1))
}

func notChecked(c findings.Check) bool { return !c.Conclusive() }

// renderScan prints the findings, then what was not checked. Low and info
// findings are only counted unless all is set.
func renderScan(out *output.Sink, r scan.Result, s engine.Summary, all bool) {
	collected := ""
	if _, err := time.Parse(time.RFC3339, r.CollectedAt); err == nil {
		collected = " (collected " + r.CollectedAt + ")"
	}
	out.Line("Scanned: %s %s%s", r.Kind, r.Target, collected)
	out.Line("")

	rank := func(f findings.Finding) int { return slices.Index(scanSeverities, f.Severity) }
	sorted := slices.Clone(r.Findings)
	slices.SortStableFunc(sorted, func(a, b findings.Finding) int { return cmp.Compare(rank(a), rank(b)) })
	counts := map[string]int{}
	for _, f := range sorted {
		counts[f.Severity]++
		if !all && (f.Severity == "low" || f.Severity == "info") {
			continue
		}
		out.Line("%-8s  %s", strings.ToUpper(f.Severity), f.Title)
		out.Line("          Fix: %s", f.Remediation.General)
	}

	out.Line("")
	unread := 0
	for _, c := range r.Checks {
		if notChecked(c) {
			unread++
			out.Line("NOT CHECKED  %s: %s", c.ID, cmp.Or(c.Reason, string(c.State)))
		}
	}
	if n := r.Omitted.Findings; n > 0 {
		out.Line("%d findings were left out: there were too many", n)
	}
	var totals []string
	for _, severity := range scanSeverities {
		if n := counts[severity]; n > 0 {
			totals = append(totals, fmt.Sprintf("%d %s", n, severity))
		}
	}
	areas := "areas"
	if unread == 1 {
		areas = "area"
	}
	out.Line("%s · %d %s not checked", cmp.Or(strings.Join(totals, ", "), "no findings"), unread, areas)
	if s.Execution == "aborted" {
		out.Line("The scan failed internally; do not rely on this result.")
	}
	out.Line("Quick scan: no approval recorded, result not tamper-evident.")
}
