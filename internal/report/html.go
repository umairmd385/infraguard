package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

// QuickScanNotice is said of every quick scan, wherever it is shown.
const QuickScanNotice = "Quick scan: no approval recorded, result not tamper-evident."

// quickNotices adds QuickScanNotice for a quick-scan report, first.
func quickNotices(rep findings.Report, notices []string) []string {
	if !rep.QuickScan {
		return notices
	}
	return append([]string{QuickScanNotice}, notices...)
}

// RenderHTML validates rep and writes a self-contained, offline, context-escaped
// HTML5 report protected against HTML, attribute, and URL injection (T10, F09).
func RenderHTML(w io.Writer, rep findings.Report, notices ...string) error {
	if err := rep.ValidateReadable(); err != nil {
		return err
	}
	v := buildView(rep)
	v.Notices = quickNotices(rep, notices)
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
	Notices        []string
	Report         findings.Report
	Groups         []groupView
	Accepted       []findingView
	HasGapBanner   bool
	GapSummary     string
	SeverityCounts []severityCount
	ScriptHash     string
}

type severityCount struct {
	Name  string
	Count int
}

// The fixed script only filters already escaped DOM text. It never interprets
// report values as markup or sends data anywhere.
const reportFilterScript = `
const search = document.getElementById("finding-search");
const resource = document.getElementById("resource-search");
const severity = document.getElementById("severity-filter");
function filterFindings() {
  const query = search.value.toLowerCase();
  const asset = resource.value.toLowerCase();
  let count = 0;
  document.querySelectorAll("[data-finding]").forEach(function(row) {
    const match = (!severity.value || row.dataset.severity === severity.value) &&
      row.textContent.toLowerCase().includes(query) &&
      row.dataset.asset.toLowerCase().includes(asset);
    row.hidden = !match;
    if (match) count++;
  });
  document.querySelectorAll("[data-group]").forEach(function(group) {
    group.hidden = !Array.from(group.querySelectorAll("[data-finding]")).some(function(row) { return !row.hidden; });
  });
  document.getElementById("filter-count").textContent = count + " matching findings";
}
[search, resource, severity].forEach(function(input) { input.addEventListener("input", filterFindings); });
filterFindings();
`

func evidenceRows(f findings.Finding) []evidenceRow {
	er := make([]evidenceRow, len(f.Evidence))
	for i, ev := range f.Evidence {
		kvs := make([]kvRow, 0, len(ev.Data))
		for k, v := range ev.Data {
			kvs = append(kvs, kvRow{Key: k, Val: v})
		}
		slices.SortFunc(kvs, func(a, b kvRow) int { return cmp.Compare(a.Key, b.Key) })
		er[i] = evidenceRow{Type: ev.Type, Fields: kvs}
	}
	return er
}

func buildView(rep findings.Report) view {
	groups, accepted := Correlate(rep)
	gv := make([]groupView, len(groups))
	for i, g := range groups {
		sv := make([]findingView, len(g.Steps))
		for j, st := range g.Steps {
			sv[j] = findingView{Order: st.Order, Note: st.Note, F: st.Finding, EvidenceRows: evidenceRows(st.Finding)}
		}
		gv[i] = groupView{ActionGroup: g, StepViews: sv}
	}

	av := make([]findingView, len(accepted))
	for i, f := range accepted {
		av[i] = findingView{F: f, EvidenceRows: evidenceRows(f)}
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
	counts := map[string]int{}
	for _, f := range rep.Findings {
		counts[f.Severity]++
	}
	var severityCounts []severityCount
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		severityCounts = append(severityCounts, severityCount{severity, counts[severity]})
	}
	sum := sha256.Sum256([]byte(reportFilterScript))
	return view{
		Report:         rep,
		Groups:         gv,
		Accepted:       av,
		HasGapBanner:   len(gap) > 0,
		GapSummary:     strings.Join(gap, " | "),
		SeverityCounts: severityCounts,
		ScriptHash:     base64.StdEncoding.EncodeToString(sum[:]),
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
}).Parse(`{{define "body"}}
      <p><strong>Impact:</strong> <span class="impact">{{.F.Impact}}</span></p>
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
{{end}}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-{{.ScriptHash}}'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'">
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
  .impact { white-space: pre-line; }
  [hidden] { display: none !important; }
  input, select { font: inherit; max-width: 100%; }
</style>
</head>
<body>
{{range .Notices}}<section class="card warn"><strong>{{.}}</strong></section>
{{end}}<header class="card">
  <h1>InfraGuard Assessment Report</h1>
  <p class="muted">Run <code>{{.Report.RunID}}</code> &middot; Schema {{.Report.SchemaVersion}} &middot; Activity <strong>{{.Report.Activity}}</strong> ({{.Report.Network}}) &middot; Tool {{.Report.ToolVersion}}</p>
  <p><strong>Execution:</strong> {{.Report.Execution}} &middot; <strong>Outcome:</strong> {{.Report.Outcome}} &middot; <strong>Coverage:</strong> {{.Report.Coverage.Status}} ({{.Report.Coverage.Conclusive}}/{{.Report.Coverage.Applicable}})</p>
  {{if not .Report.QuickScan}}<p class="muted">Trust Store: {{.Report.TrustStore}} (<code>{{.Report.TrustStoreSHA256}}</code>)</p>{{end}}
</header>

<section class="card">
  <h2>Executive summary</h2>
  <p>{{len .Report.Findings}} findings recorded. {{range .SeverityCounts}}<span class="badge sev-{{.Name}}">{{.Name}} {{.Count}}</span> {{end}}</p>
  <p>Coverage {{.Report.Coverage.Status}} · {{.Report.Coverage.Conclusive}} of {{.Report.Coverage.Applicable}} applicable checks conclusive.</p>
  <p class="muted">Report integrity depends on the source verification. Use the report verification and diff commands to verify the run and compare history.</p>
</section>

<section class="card" aria-label="Finding filters">
  <h2>Filter findings</h2>
  <p><label>Search <input id="finding-search" type="search"></label>
  <label>Resource <input id="resource-search" type="search"></label>
  <label>Severity <select id="severity-filter"><option value="">All</option>
  {{range .SeverityCounts}}<option value="{{.Name}}">{{.Name}}</option>{{end}}</select></label></p>
  <p id="filter-count" role="status" aria-live="polite"></p>
  <noscript>Filtering requires the report's local script. All findings are shown.</noscript>
</section>

{{if .HasGapBanner}}
<section class="card warn">
  <strong>Coverage Notice:</strong> Assessment is partial or scoped (<code>{{.GapSummary}}</code>). Unassessed or incomplete checks are unverified, never safe.
</section>
{{end}}

<section class="card">
  <h2>Correlated Remediation Playbooks</h2>
  {{if not .Groups}}<p class="muted">{{if .Accepted}}No open findings; accepted findings are listed below.{{else}}No findings recorded in this report.{{end}}</p>{{end}}
  {{range .Groups}}
  <article class="card" data-group>
    <h3>[{{.AssetKind}}] {{.Asset}} <span class="badge sev-{{.HighestSev}}">{{.HighestSev}}</span></h3>
    {{if .ResolvedIPs}}<p class="muted">Resolved IPs: {{join .ResolvedIPs ", "}}</p>{{end}}
    {{if .Notes}}<ul>{{range .Notes}}<li><strong>Dependency:</strong> {{.}}</li>{{end}}</ul>{{end}}
    {{if .VerifyCmds}}<p class="muted">Safe verification hints: {{range .VerifyCmds}}<code>{{.}}</code> {{end}}</p>{{end}}
    {{range .StepViews}}
    <div data-finding data-severity="{{.F.Severity}}" data-asset="{{.F.Asset.Name}}" style="margin-top:0.75rem; padding-top:0.65rem; border-top:1px solid var(--border);">
      <p><strong>Step {{.Order}}:</strong> <span class="badge sev-{{.F.Severity}}">{{.F.Severity}}</span> <strong>{{.F.Title}}</strong> <span class="muted">({{.F.CheckID}} / {{.F.ID}} / confidence {{.F.Confidence}})</span>{{if .Note}} &mdash; <em>{{.Note}}</em>{{end}}</p>
      {{template "body" .}}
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
  {{range .Accepted}}
  <article class="card" data-finding data-severity="{{.F.Severity}}" data-asset="{{.F.Asset.Name}}">
    <p><span class="badge sev-{{.F.Severity}}">{{.F.Severity}}</span> <strong>{{.F.Title}}</strong> [{{.F.Asset.Kind}}] <code>{{.F.Asset.Name}}</code></p>
    <p class="muted">{{.F.CheckID}} / {{.F.ID}} / key <code>{{.F.Key}}</code> / confidence {{.F.Confidence}}</p>
    <p>Exception <code>{{.F.Acceptance.ExceptionID}}</code> &middot; approved by {{.F.Acceptance.ApprovedBy}} &middot; reference {{.F.Acceptance.Reference}} &middot; not after {{.F.Acceptance.NotAfter}}</p>
    <details><summary class="muted">Impact, remediation and evidence</summary>
      {{template "body" .}}
    </details>
  </article>
  {{end}}
</section>
{{end}}

<section class="card">
  <h2>Checks ({{len .Report.Checks}})</h2>
  <table>
    <thead><tr><th>Check</th><th>Target</th><th>State</th><th>Reason</th><th>Completeness</th><th>Endpoints</th></tr></thead>
    <tbody>
    {{range .Report.Checks}}
      <tr><td><code>{{.ID}}</code></td><td><code>{{.Target}}</code></td><td>{{.State}}</td><td>{{.Reason}}</td><td>{{.Completeness}}</td><td>{{.EndpointCoverage}}{{if .RegionsExcluded}}<br>Regions left out: {{range $i, $r := .RegionsExcluded}}{{if $i}}, {{end}}{{$r}}{{end}}{{end}}</td></tr>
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
<script>` + reportFilterScript + `</script>
</body>
</html>
`))
