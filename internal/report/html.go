package report

import (
	"cmp"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

// RenderHTML validates rep and writes a self-contained, offline, context-escaped
// HTML5 report protected against HTML, attribute, and URL injection (T10, F09).
func RenderHTML(w io.Writer, rep findings.Report) error {
	if err := rep.ValidateReadable(); err != nil {
		return err
	}
	v := buildView(rep)
	return htmlTmpl.Execute(w, v)
}

type evidenceRow struct {
	Type   string
	Fields []kvRow
}

type kvRow struct{ Key, Val string }

type findingView struct {
	Order        int
	Note         string
	F            findings.Finding
	EvidenceRows []evidenceRow
}

type groupView struct {
	ActionGroup
	StepViews []findingView
}

type view struct {
	Report       findings.Report
	Groups       []groupView
	Accepted     []findings.Finding
	HasGapBanner bool
	GapSummary   string
}

func buildView(rep findings.Report) view {
	groups, accepted := Correlate(rep)
	gv := make([]groupView, len(groups))
	for i, g := range groups {
		sv := make([]findingView, len(g.Steps))
		for j, st := range g.Steps {
			er := make([]evidenceRow, len(st.Finding.Evidence))
			for k, ev := range st.Finding.Evidence {
				kvs := make([]kvRow, 0, len(ev.Data))
				for fk, fv := range ev.Data {
					kvs = append(kvs, kvRow{Key: fk, Val: fv})
				}
				slices.SortFunc(kvs, func(a, b kvRow) int { return cmp.Compare(a.Key, b.Key) })
				er[k] = evidenceRow{Type: ev.Type, Fields: kvs}
			}
			sv[j] = findingView{Order: st.Order, Note: st.Note, F: st.Finding, EvidenceRows: er}
		}
		gv[i] = groupView{ActionGroup: g, StepViews: sv}
	}

	var gap []string
	if rep.Execution != "complete" {
		gap = append(gap, "execution="+rep.Execution)
	}
	if rep.Coverage.Status != "sufficient" {
		gap = append(gap, "coverage="+rep.Coverage.Status)
	}
	if len(rep.NotAssessed) > 0 {
		gap = append(gap, "not_assessed="+strings.Join(rep.NotAssessed, ","))
	}
	if rep.Omitted.Findings > 0 || rep.Omitted.Evidence > 0 {
		gap = append(gap, "omitted_items_present")
		for _, o := range rep.Omitted.ByCheck {
			gap = append(gap, fmt.Sprintf("omitted %s %s=%d", o.CheckID, o.Severity, o.Count))
		}
	}
	return view{
		Report:       rep,
		Groups:       gv,
		Accepted:     accepted,
		HasGapBanner: len(gap) > 0,
		GapSummary:   strings.Join(gap, " | "),
	}
}

func safeURL(raw string) string {
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.String()
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"safeURL": safeURL,
	"join":    strings.Join,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'">
<title>InfraGuard Report — {{.Report.RunID}}</title>
<style>
  :root { color-scheme: light dark; --bg: #0f172a; --card: #1e293b; --fg: #e2e8f0; --muted: #94a3b8; --border: #334155; }
  @media (prefers-color-scheme: light) { :root { --bg: #f8fafc; --card: #ffffff; --fg: #0f172a; --muted: #475569; --border: #cbd5e1; } }
  body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1080px; padding: 0 1rem; background: var(--bg); color: var(--fg); line-height: 1.5; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1.25rem; }
  .warn { border-left: 4px solid #f59e0b; }
  .badge { display: inline-block; padding: 0.1rem 0.5rem; border-radius: 4px; font-size: 0.78rem; font-weight: 600; text-transform: uppercase; border: 1px solid var(--border); }
  .sev-critical { background: #7f1d1d; color: #fecaca; } .sev-high { background: #9a3412; color: #fed7aa; }
  .sev-medium { background: #854d0e; color: #fef08a; } .sev-low { background: #1e3a8a; color: #bfdbfe; } .sev-info { background: #334155; color: #e2e8f0; }
  table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; font-size: 0.9rem; }
  th, td { text-align: left; padding: 0.45rem 0.6rem; border-bottom: 1px solid var(--border); vertical-align: top; }
  code, pre { font-family: ui-monospace, monospace; font-size: 0.85rem; }
  .muted { color: var(--muted); font-size: 0.88rem; }
</style>
</head>
<body>
<header class="card">
  <h1>InfraGuard Assessment Report</h1>
  <p class="muted">Run <code>{{.Report.RunID}}</code> &middot; Schema {{.Report.SchemaVersion}} &middot; Activity <strong>{{.Report.Activity}}</strong> ({{.Report.Network}}) &middot; Tool {{.Report.ToolVersion}}</p>
  <p><strong>Execution:</strong> {{.Report.Execution}} &middot; <strong>Outcome:</strong> {{.Report.Outcome}} &middot; <strong>Coverage:</strong> {{.Report.Coverage.Status}} ({{.Report.Coverage.Conclusive}}/{{.Report.Coverage.Applicable}})</p>
  <p class="muted">Trust Store: {{.Report.TrustStore}} (<code>{{.Report.TrustStoreSHA256}}</code>)</p>
</header>

{{if .HasGapBanner}}
<section class="card warn">
  <strong>Coverage Notice:</strong> Assessment is partial or scoped (<code>{{.GapSummary}}</code>). Unassessed or incomplete checks are unverified, never safe.
</section>
{{end}}

<section class="card">
  <h2>Correlated Remediation Playbooks</h2>
  {{if not .Groups}}<p class="muted">{{if .Accepted}}No open findings; accepted findings are listed below.{{else}}No findings recorded in this report.{{end}}</p>{{end}}
  {{range .Groups}}
  <article class="card">
    <h3>[{{.AssetKind}}] {{.Asset}} <span class="badge sev-{{.HighestSev}}">{{.HighestSev}}</span></h3>
    {{if .ResolvedIPs}}<p class="muted">Resolved IPs: {{join .ResolvedIPs ", "}}</p>{{end}}
    {{if .Notes}}<ul>{{range .Notes}}<li><strong>Dependency:</strong> {{.}}</li>{{end}}</ul>{{end}}
    {{if .VerifyCmds}}<p class="muted">Safe verification hints: {{range .VerifyCmds}}<code>{{.}}</code> {{end}}</p>{{end}}
    {{range .StepViews}}
    <div style="margin-top:0.75rem; padding-top:0.65rem; border-top:1px solid var(--border);">
      <p><strong>Step {{.Order}}:</strong> <span class="badge sev-{{.F.Severity}}">{{.F.Severity}}</span> <strong>{{.F.Title}}</strong> <span class="muted">({{.F.CheckID}} / {{.F.ID}} / confidence {{.F.Confidence}})</span>{{if .Note}} &mdash; <em>{{.Note}}</em>{{end}}</p>
      <p><strong>Impact:</strong> {{.F.Impact}}</p>
      <p><strong>Remediation:</strong> {{.F.Remediation.General}}</p>
      {{if .F.Remediation.PlatformSpecific}}<ul>{{range .F.Remediation.PlatformSpecific}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
      {{if .F.Verification}}<p><strong>Verify:</strong> {{.F.Verification}}</p>{{end}}
      {{if .EvidenceRows}}
      <details><summary class="muted">Redacted Evidence ({{len .EvidenceRows}})</summary>
        <ul>{{range .EvidenceRows}}<li><code>{{.Type}}</code>: {{range .Fields}}<code>{{.Key}}={{.Val}}</code> {{end}}</li>{{end}}</ul>
      </details>
      {{end}}
      {{if .F.References}}
      <p class="muted">References: {{range .F.References}}{{$u := safeURL .}}{{if $u}}<a href="{{$u}}" rel="noreferrer noopener">{{.}}</a> {{else}}<code>{{.}}</code> {{end}}{{end}}</p>
      {{end}}
    </div>
    {{end}}
    {{if .Discovered}}
    <p class="muted" style="margin-top:0.75rem;">Advisory passive inventory (never auto-targeted): {{range .Discovered}}<code>{{.Name}}</code> ({{.Source}}) {{end}}</p>
    {{end}}
  </article>
  {{end}}
</section>

{{if .Accepted}}
<section class="card">
  <h2>Accepted ({{len .Accepted}})</h2>
  <p class="muted">Covered by a finding exception. Still present; not part of the remediation order.</p>
  <table>
    <thead><tr><th>Severity</th><th>Asset</th><th>Check</th><th>Title</th><th>Exception</th><th>Approved by</th><th>Reference</th><th>Not after</th></tr></thead>
    <tbody>
    {{range .Accepted}}
      <tr><td>{{.Severity}}</td><td><code>{{.Asset.Name}}</code></td><td><code>{{.CheckID}}</code></td><td>{{.Title}}</td><td><code>{{.Acceptance.ExceptionID}}</code></td><td>{{.Acceptance.ApprovedBy}}</td><td>{{.Acceptance.Reference}}</td><td>{{.Acceptance.NotAfter}}</td></tr>
    {{end}}
    </tbody>
  </table>
</section>
{{end}}

<section class="card">
  <h2>Checks ({{len .Report.Checks}})</h2>
  <table>
    <thead><tr><th>Check</th><th>Target</th><th>State</th><th>Reason</th><th>Completeness</th><th>Endpoints</th></tr></thead>
    <tbody>
    {{range .Report.Checks}}
      <tr><td><code>{{.ID}}</code></td><td><code>{{.Target}}</code></td><td>{{.State}}</td><td>{{.Reason}}</td><td>{{.Completeness}}</td><td>{{.EndpointCoverage}}</td></tr>
    {{end}}
    </tbody>
  </table>
</section>

{{if .Report.Discovered}}
<section class="card">
  <h2>Passive Inventory (Advisory Only)</h2>
  <table>
    <thead><tr><th>Name</th><th>Parent Domain</th><th>Source</th><th>Status</th></tr></thead>
    <tbody>
    {{range .Report.Discovered}}
      <tr><td><code>{{.Name}}</code></td><td><code>{{.ParentDomain}}</code></td><td>{{.Source}}</td><td>{{.Status}}</td></tr>
    {{end}}
    </tbody>
  </table>
</section>
{{end}}
</body>
</html>
`))
