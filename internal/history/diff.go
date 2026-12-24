// Package history implements M6 verified run history listing and regression-safe
// report comparison (`diff`), enforcing that incomplete runs never mark findings
// as fixed and schema downgrades are refused (T35/N35, F10).
package history

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
)

// ErrSchemaDowngrade is returned when current has an older schema minor version
// than previous, which could otherwise bypass 1.2 observation guarantees (T35).
var ErrSchemaDowngrade = errors.New("refusing report schema downgrade")

// RunMeta summarizes one report compared in a diff.
type RunMeta struct {
	RunID         string            `json:"run_id"`
	SchemaVersion string            `json:"schema_version"`
	Activity      string            `json:"activity"`
	Network       string            `json:"network"`
	Start         time.Time         `json:"start"`
	End           time.Time         `json:"end"`
	Execution     string            `json:"execution"`
	Outcome       string            `json:"outcome"`
	Coverage      findings.Coverage `json:"coverage"`
}

// PersistentFinding is a finding present in both previous and current reports.
type PersistentFinding struct {
	Previous        findings.Finding `json:"previous"`
	Current         findings.Finding `json:"current"`
	SeverityChanged bool             `json:"severity_changed"`
	// AcceptanceLapsed is set when an accepted finding is live again.
	AcceptanceLapsed bool `json:"acceptance_lapsed"`
}

// IndeterminateFinding is a previous finding absent from current that cannot be
// verified as fixed (for example because current was incomplete or skipped checks).
type IndeterminateFinding struct {
	Finding findings.Finding `json:"finding"`
	Reason  string           `json:"reason"`
}

// CheckDelta records a check whose state or completeness changed between runs.
type CheckDelta struct {
	ID             string         `json:"id"`
	Target         string         `json:"target"`
	PreviousState  findings.State `json:"previous_state,omitempty"`
	CurrentState   findings.State `json:"current_state,omitempty"`
	CurrentReason  string         `json:"current_reason,omitempty"`
	CurrentComplet string         `json:"current_completeness,omitempty"`
}

// Summary counts comparison outcomes.
type Summary struct {
	New           int `json:"new"`
	Persistent    int `json:"persistent"`
	Fixed         int `json:"fixed"`
	Indeterminate int `json:"indeterminate"`
	// Accepted counts the current findings covered by an exception.
	Accepted   int  `json:"accepted"`
	Lapsed     int  `json:"lapsed"`
	Regression bool `json:"regression"`
}

// Comparison is the structured result of diffing previous against current.
type Comparison struct {
	Previous      RunMeta                `json:"previous"`
	Current       RunMeta                `json:"current"`
	Summary       Summary                `json:"summary"`
	New           []findings.Finding     `json:"new,omitempty"`
	Persistent    []PersistentFinding    `json:"persistent,omitempty"`
	Fixed         []findings.Finding     `json:"fixed,omitempty"`
	Indeterminate []IndeterminateFinding `json:"indeterminate,omitempty"`
	CheckChanges  []CheckDelta           `json:"check_changes,omitempty"`
	// Unverified names the inputs, previous or current, that no audit ledger
	// was held against.
	Unverified []string `json:"unverified_inputs,omitempty"`
}

var sevRank = map[string]int{
	"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1,
}

func schemaMinor(v string) (int, error) {
	maj, minStr, ok := strings.Cut(v, ".")
	if !ok || maj != "1" {
		return 0, findings.ErrReport
	}
	n, err := strconv.Atoi(minStr)
	if err != nil || n < 0 {
		return 0, findings.ErrReport
	}
	return n, nil
}

func metaOf(r findings.Report) RunMeta {
	return RunMeta{
		RunID:         r.RunID,
		SchemaVersion: r.SchemaVersion,
		Activity:      r.Activity,
		Network:       r.Network,
		Start:         r.Start,
		End:           r.End,
		Execution:     r.Execution,
		Outcome:       r.Outcome,
		Coverage:      r.Coverage,
	}
}

func sortFindings(list []findings.Finding) {
	slices.SortFunc(list, func(a, b findings.Finding) int {
		return cmp.Or(
			cmp.Compare(sevRank[b.Severity], sevRank[a.Severity]),
			cmp.Compare(a.Asset.Kind, b.Asset.Kind),
			cmp.Compare(a.Asset.Name, b.Asset.Name),
			cmp.Compare(a.CheckID, b.CheckID),
			cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.Fingerprint, b.Fingerprint),
		)
	})
}

// Compare diffs two validated reports while enforcing schema-downgrade refusal
// and preventing incomplete/omitted/unverified runs from marking findings fixed.
func Compare(prev, curr findings.Report) (Comparison, error) {
	if err := prev.ValidateReadable(); err != nil {
		return Comparison{}, err
	}
	if err := curr.ValidateReadable(); err != nil {
		return Comparison{}, err
	}
	prevMinor, err := schemaMinor(prev.SchemaVersion)
	if err != nil {
		return Comparison{}, err
	}
	currMinor, err := schemaMinor(curr.SchemaVersion)
	if err != nil {
		return Comparison{}, err
	}
	if currMinor < prevMinor {
		return Comparison{}, fmt.Errorf("%w: previous %s > current %s", ErrSchemaDowngrade, prev.SchemaVersion, curr.SchemaVersion)
	}

	prevByFP := make(map[string]findings.Finding, len(prev.Findings))
	for _, f := range prev.Findings {
		prevByFP[f.Fingerprint] = f
	}
	currByFP := make(map[string]findings.Finding, len(curr.Findings))
	for _, f := range curr.Findings {
		currByFP[f.Fingerprint] = f
	}

	type ckKey struct{ id, target string }
	prevChecks := make(map[ckKey]findings.Check, len(prev.Checks))
	for _, c := range prev.Checks {
		prevChecks[ckKey{c.ID, c.Target}] = c
	}
	currChecks := make(map[ckKey]findings.Check, len(curr.Checks))
	for _, c := range curr.Checks {
		currChecks[ckKey{c.ID, c.Target}] = c
	}

	comp := Comparison{
		Previous: metaOf(prev),
		Current:  metaOf(curr),
	}

	accepted, lapsed, liveNew := 0, 0, 0
	for _, f := range curr.Findings {
		if f.Acceptance != nil {
			accepted++
		}
		if pf, existed := prevByFP[f.Fingerprint]; existed {
			p := PersistentFinding{
				Previous:         pf,
				Current:          f,
				SeverityChanged:  pf.Severity != f.Severity,
				AcceptanceLapsed: pf.Acceptance != nil && f.Acceptance == nil,
			}
			if p.AcceptanceLapsed {
				lapsed++
			}
			comp.Persistent = append(comp.Persistent, p)
		} else {
			if f.Acceptance == nil {
				liveNew++
			}
			comp.New = append(comp.New, f)
		}
	}

	for _, f := range prev.Findings {
		if _, stillPresent := currByFP[f.Fingerprint]; stillPresent {
			continue
		}
		key := ckKey{f.CheckID, f.Asset.Name}
		reason := missingReason(curr, currChecks[key])
		if reason == "" {
			reason = regionGap(prevChecks[key], currChecks[key])
		}
		if reason != "" {
			comp.Indeterminate = append(comp.Indeterminate, IndeterminateFinding{
				Finding: f,
				Reason:  reason,
			})
			continue
		}
		comp.Fixed = append(comp.Fixed, f)
	}

	sortFindings(comp.New)
	sortFindings(comp.Fixed)
	slices.SortFunc(comp.Persistent, func(a, b PersistentFinding) int {
		return cmp.Or(
			cmp.Compare(sevRank[b.Current.Severity], sevRank[a.Current.Severity]),
			cmp.Compare(a.Current.Asset.Name, b.Current.Asset.Name),
			cmp.Compare(a.Current.CheckID, b.Current.CheckID),
			cmp.Compare(a.Current.Fingerprint, b.Current.Fingerprint),
		)
	})
	slices.SortFunc(comp.Indeterminate, func(a, b IndeterminateFinding) int {
		return cmp.Or(
			cmp.Compare(sevRank[b.Finding.Severity], sevRank[a.Finding.Severity]),
			cmp.Compare(a.Finding.Asset.Name, b.Finding.Asset.Name),
			cmp.Compare(a.Finding.CheckID, b.Finding.CheckID),
			cmp.Compare(a.Finding.Fingerprint, b.Finding.Fingerprint),
		)
	})

	allKeys := map[ckKey]bool{}
	for k := range prevChecks {
		allKeys[k] = true
	}
	for k := range currChecks {
		allKeys[k] = true
	}
	for k := range allKeys {
		pc, pok := prevChecks[k]
		cc, cok := currChecks[k]
		if !pok || !cok || pc.State != cc.State || pc.Completeness != cc.Completeness {
			comp.CheckChanges = append(comp.CheckChanges, CheckDelta{
				ID:             k.id,
				Target:         k.target,
				PreviousState:  pc.State,
				CurrentState:   cc.State,
				CurrentReason:  cc.Reason,
				CurrentComplet: cc.Completeness,
			})
		}
	}
	slices.SortFunc(comp.CheckChanges, func(a, b CheckDelta) int {
		return cmp.Or(cmp.Compare(a.Target, b.Target), cmp.Compare(a.ID, b.ID))
	})

	comp.Summary = Summary{
		New:           len(comp.New),
		Persistent:    len(comp.Persistent),
		Fixed:         len(comp.Fixed),
		Indeterminate: len(comp.Indeterminate),
		Accepted:      accepted,
		Lapsed:        lapsed,
		Regression:    liveNew > 0 || lapsed > 0,
	}
	return comp, nil
}

// missingReason explains why a missing finding from previous cannot be claimed
// fixed in current; "" means current conclusively evaluated the check with no
// omitted findings.
func missingReason(curr findings.Report, matched findings.Check) string {
	if curr.Execution != "complete" {
		if curr.Execution == "aborted" {
			return "run_aborted"
		}
		return "run_incomplete"
	}
	if curr.Omitted.Findings > 0 {
		return "findings_omitted"
	}
	if matched.ID == "" {
		return "check_missing"
	}
	if matched.Completeness != "" && matched.Completeness != findings.Complete {
		return "check_partial"
	}
	switch matched.State {
	case findings.Pass, findings.Fail, findings.Warning:
		return ""
	case findings.NotApplicable:
		return "check_not_applicable"
	case findings.Skipped:
		return "check_skipped"
	case findings.Error:
		return "check_error"
	case findings.Unknown:
		return "check_unknown"
	default:
		return "check_unresolved"
	}
}

// regionGap explains why curr did not look everywhere prev did; "" means it
// did, or the check does not depend on regions. Reports before 1.5 do not say
// which regions were read.
func regionGap(prev, curr findings.Check) string {
	if !findings.RegionScoped(curr.ID) {
		return ""
	}
	if len(prev.Regions) == 0 || len(curr.Regions) == 0 {
		return "region_coverage_unknown"
	}
	for _, r := range prev.Regions {
		if !slices.Contains(curr.Regions, r) {
			return "region_coverage_reduced"
		}
	}
	return ""
}

// RenderText writes a concise, terminal-safe plain-text comparison summary.
func RenderText(w io.Writer, c Comparison) error {
	clean := func(s string) string { return output.Clean(output.Redact(s)) }
	var b strings.Builder
	fmt.Fprintf(&b, "previous %s (%s, %s/%s, schema %s, execution=%s, outcome=%s)\n",
		c.Previous.RunID, c.Previous.Start.UTC().Format(time.RFC3339), clean(c.Previous.Activity), clean(c.Previous.Network), c.Previous.SchemaVersion, c.Previous.Execution, c.Previous.Outcome)
	fmt.Fprintf(&b, "current  %s (%s, %s/%s, schema %s, execution=%s, outcome=%s)\n",
		c.Current.RunID, c.Current.Start.UTC().Format(time.RFC3339), clean(c.Current.Activity), clean(c.Current.Network), c.Current.SchemaVersion, c.Current.Execution, c.Current.Outcome)
	fmt.Fprintf(&b, "summary: new=%d persistent=%d fixed=%d indeterminate=%d accepted=%d lapsed=%d regression=%t\n",
		c.Summary.New, c.Summary.Persistent, c.Summary.Fixed, c.Summary.Indeterminate, c.Summary.Accepted, c.Summary.Lapsed, c.Summary.Regression)
	for _, name := range c.Unverified {
		fmt.Fprintf(&b, "UNVERIFIED INPUT %s: not checked against an audit ledger\n", name)
	}
	mark := func(f findings.Finding) string {
		if f.Acceptance == nil {
			return ""
		}
		return " [accepted by " + clean(f.Acceptance.ExceptionID) + " until " + clean(f.Acceptance.NotAfter) + "]"
	}
	for _, f := range c.New {
		fmt.Fprintf(&b, "NEW           [%s] %s %s (%s): %s%s\n", f.Severity, clean(f.Asset.Name), clean(f.CheckID), clean(f.ID), clean(f.Title), mark(f))
	}
	for _, p := range c.Persistent {
		note := mark(p.Current)
		if p.AcceptanceLapsed {
			note = " [acceptance lapsed]"
		}
		fmt.Fprintf(&b, "PERSISTENT    [%s] %s %s (%s): %s%s\n", p.Current.Severity, clean(p.Current.Asset.Name), clean(p.Current.CheckID), clean(p.Current.ID), clean(p.Current.Title), note)
	}
	for _, f := range c.Fixed {
		fmt.Fprintf(&b, "FIXED         [%s] %s %s (%s): %s\n", f.Severity, clean(f.Asset.Name), clean(f.CheckID), clean(f.ID), clean(f.Title))
	}
	for _, in := range c.Indeterminate {
		fmt.Fprintf(&b, "INDETERMINATE [%s] %s %s (%s, reason=%s): %s\n",
			in.Finding.Severity, clean(in.Finding.Asset.Name), clean(in.Finding.CheckID), clean(in.Finding.ID), clean(in.Reason), clean(in.Finding.Title))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// RenderJSON encodes Comparison as indented JSON.
func RenderJSON(w io.Writer, c Comparison) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

// RenderHTML writes a CSP-protected, context-escaped HTML diff report.
func RenderHTML(w io.Writer, c Comparison) error {
	return diffHTMLTmpl.Execute(w, c)
}

var diffHTMLTmpl = template.Must(template.New("diff").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'">
<title>InfraGuard Diff — {{.Previous.RunID}} vs {{.Current.RunID}}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1080px; padding: 0 1rem; color: #0f172a; background: #f8fafc; line-height: 1.5; }
  .card { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
  .warn { border-left: 4px solid #f59e0b; }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td { text-align: left; padding: 0.45rem 0.6rem; border-bottom: 1px solid #cbd5e1; vertical-align: top; }
  code { font-family: ui-monospace, monospace; font-size: 0.85rem; }
</style>
</head>
<body>
<header class="card">
  <h1>InfraGuard Historical Diff</h1>
  <p><strong>Previous:</strong> <code>{{.Previous.RunID}}</code> ({{.Previous.Execution}} / {{.Previous.Outcome}} / schema {{.Previous.SchemaVersion}})</p>
  <p><strong>Current:</strong> <code>{{.Current.RunID}}</code> ({{.Current.Execution}} / {{.Current.Outcome}} / schema {{.Current.SchemaVersion}})</p>
  <p><strong>Summary:</strong> New={{.Summary.New}} &middot; Persistent={{.Summary.Persistent}} &middot; Fixed={{.Summary.Fixed}} &middot; Indeterminate={{.Summary.Indeterminate}} &middot; Accepted={{.Summary.Accepted}} &middot; Lapsed={{.Summary.Lapsed}} &middot; Regression={{.Summary.Regression}}</p>
</header>
{{range .Unverified}}<section class="card warn"><strong>UNVERIFIED INPUT:</strong> the {{.}} report was not checked against an audit ledger and may have been edited.</section>
{{end}}{{if ne .Current.Execution "complete"}}
<section class="card warn"><strong>Incomplete Current Run:</strong> Missing findings cannot be claimed as fixed (execution={{.Current.Execution}}).</section>
{{end}}
<section class="card"><h2>New ({{.Summary.New}})</h2>
  {{if not .New}}<p>None.</p>{{else}}<table><thead><tr><th>Severity</th><th>Asset</th><th>Check</th><th>Title</th></tr></thead><tbody>{{range .New}}<tr><td>{{.Severity}}</td><td><code>{{.Asset.Name}}</code></td><td><code>{{.CheckID}}</code></td><td>{{.Title}}{{with .Acceptance}} <em>(accepted by {{.ExceptionID}} until {{.NotAfter}})</em>{{end}}</td></tr>{{end}}</tbody></table>{{end}}
</section>
<section class="card"><h2>Indeterminate ({{.Summary.Indeterminate}})</h2>
  {{if not .Indeterminate}}<p>None.</p>{{else}}<table><thead><tr><th>Severity</th><th>Asset</th><th>Check</th><th>Reason</th><th>Title</th></tr></thead><tbody>{{range .Indeterminate}}<tr><td>{{.Finding.Severity}}</td><td><code>{{.Finding.Asset.Name}}</code></td><td><code>{{.Finding.CheckID}}</code></td><td><code>{{.Reason}}</code></td><td>{{.Finding.Title}}</td></tr>{{end}}</tbody></table>{{end}}
</section>
<section class="card"><h2>Fixed ({{.Summary.Fixed}})</h2>
  {{if not .Fixed}}<p>None.</p>{{else}}<table><thead><tr><th>Severity</th><th>Asset</th><th>Check</th><th>Title</th></tr></thead><tbody>{{range .Fixed}}<tr><td>{{.Severity}}</td><td><code>{{.Asset.Name}}</code></td><td><code>{{.CheckID}}</code></td><td>{{.Title}}</td></tr>{{end}}</tbody></table>{{end}}
</section>
<section class="card"><h2>Persistent ({{.Summary.Persistent}})</h2>
  {{if not .Persistent}}<p>None.</p>{{else}}<table><thead><tr><th>Severity</th><th>Asset</th><th>Check</th><th>Title</th></tr></thead><tbody>{{range .Persistent}}<tr><td>{{.Current.Severity}}</td><td><code>{{.Current.Asset.Name}}</code></td><td><code>{{.Current.CheckID}}</code></td><td>{{.Current.Title}}{{if .AcceptanceLapsed}} <strong>(acceptance lapsed)</strong>{{end}}{{with .Current.Acceptance}} <em>(accepted by {{.ExceptionID}} until {{.NotAfter}})</em>{{end}}</td></tr>{{end}}</tbody></table>{{end}}
</section>
</body>
</html>
`))
