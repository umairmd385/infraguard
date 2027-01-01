package assessment

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/umairmd385/infraguard/internal/cloudposture"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/intelligence"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
)

const maxReportBytes = 32 << 20

var ErrReport = errors.New("unsupported report format or report size exceeded")

// Render writes a derived presentation. JSON is the authoritative result.
// Rendering is bounded before any bytes are sent to the caller.
func Render(w io.Writer, format string, r Result) error {
	b := &limitedBuffer{limit: maxReportBytes}
	rows := reportRows(r)
	var err error
	switch format {
	case "json":
		err = json.NewEncoder(b).Encode(r)
	case "html":
		err = reportTemplate.Execute(b, struct {
			Result Result
			Rows   []reportRow
		}{r, rows})
	case "markdown":
		_, err = fmt.Fprintf(b, "# InfraGuard assessment\n\nProfile: %s  \nStatus: %s  \nManifest SHA-256: %s\n\nDerived presentation. JSON is authoritative.\n\n", md(r.Profile), md(r.Status), r.ManifestSHA256)
		if err == nil {
			for _, row := range rows {
				_, err = fmt.Fprintf(b, "- **%s** %s — %s (score %d, accepted: %t)\n", md(row.Severity), md(row.Rule), md(row.Resource), row.Score, row.Accepted)
				if err != nil {
					break
				}
			}
		}
	case "csv":
		c := csv.NewWriter(b)
		err = c.Write([]string{"finding_id", "rule", "resource", "severity", "score", "accepted", "evidence"})
		for _, row := range rows {
			if err != nil {
				break
			}
			err = c.Write([]string{row.ID, cell(row.Rule), cell(row.Resource), cell(row.Severity), fmt.Sprint(row.Score), fmt.Sprint(row.Accepted), cell(row.Evidence)})
		}
		c.Flush()
		if err == nil {
			err = c.Error()
		}
	case "junit":
		suite := xmlSuite{Name: "InfraGuard", Tests: len(rows)}
		for _, row := range rows {
			t := xmlCase{Name: row.ID, Class: row.Rule}
			if !row.Accepted {
				t.Failure = &xmlFailure{Message: row.Severity + ": " + row.Resource}
				suite.Failures++
			}
			suite.Cases = append(suite.Cases, t)
		}
		if r.Status != "complete" {
			suite.Tests++
			suite.Failures++
			suite.Cases = append(suite.Cases, xmlCase{Name: "coverage", Class: "assessment", Failure: &xmlFailure{Message: "Assessment incomplete"}})
		}
		err = xml.NewEncoder(b).Encode(suite)
	case "sarif":
		err = writeSARIF(b, r, rows)
	case "jsonl":
		enc := json.NewEncoder(b)
		for _, row := range rows {
			if err = enc.Encode(struct {
				Version int       `json:"version"`
				Status  string    `json:"assessment_status"`
				Finding reportRow `json:"finding"`
			}{1, r.Status, row}); err != nil {
				break
			}
		}
		if err == nil {
			err = enc.Encode(struct {
				Version int    `json:"version"`
				Status  string `json:"assessment_status"`
				Type    string `json:"type"`
			}{1, r.Status, "assessment_summary"})
		}
	default:
		return ErrReport
	}
	if err != nil {
		return err
	}
	_, err = w.Write(b.buf.Bytes())
	return err
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		return 0, ErrReport
	}
	return b.buf.Write(p)
}

type reportRow struct {
	ID          string                 `json:"id"`
	Rule        string                 `json:"rule"`
	Resource    string                 `json:"resource"`
	Severity    string                 `json:"severity"`
	Score       int                    `json:"score"`
	Accepted    bool                   `json:"accepted"`
	Evidence    string                 `json:"evidence"`
	Remediation string                 `json:"remediation,omitempty"`
	Controls    []intelligence.Mapping `json:"controls,omitempty"`
}
type xmlFailure struct {
	Message string `xml:"message,attr"`
}

// XML needs a concrete case type for encoding.
type xmlCase struct {
	Name    string      `xml:"name,attr"`
	Class   string      `xml:"classname,attr"`
	Failure *xmlFailure `xml:"failure,omitempty"`
}
type xmlSuite struct {
	XMLName  xml.Name  `xml:"testsuite"`
	Name     string    `xml:"name,attr"`
	Tests    int       `xml:"tests,attr"`
	Failures int       `xml:"failures,attr"`
	Cases    []xmlCase `xml:"testcase"`
}

func reportRows(r Result) []reportRow {
	remediation := map[string]string{}
	findingRemediation := map[string]string{}
	for _, source := range r.Sources {
		for _, f := range source.Findings {
			e := intelligence.Entry{Source: source.ID, Resource: output.Redact(output.Clean(f.Asset.Name)), Rule: f.CheckID, Key: f.Fingerprint}
			findingRemediation[intelligence.FindingID(e)] = f.Remediation.General
		}
	}
	for _, rule := range offline.Rules() {
		remediation[rule.ID] = rule.Remediation
	}
	for _, rule := range cloudposture.Rules() {
		remediation[rule.ID] = rule.Remediation
	}
	for _, rule := range infra.Rules() {
		remediation[rule.ID] = rule.Remediation
	}
	rows := make([]reportRow, 0, len(r.Intelligence.Risks))
	for _, v := range r.Intelligence.Risks {
		clean := func(s string) string { return output.Redact(output.Clean(s)) }
		fix := findingRemediation[v.ID]
		if fix == "" {
			fix = remediation[v.Rule]
		}
		rows = append(rows, reportRow{v.ID, clean(v.Rule), clean(v.Resource), clean(v.Severity), v.Score, v.Accepted, clean(v.Evidence), clean(fix), v.Controls})
	}
	return rows
}

func cell(s string) string {
	t := strings.TrimLeftFunc(s, unicode.IsSpace)
	if len(t) > 0 && strings.ContainsRune("=+-@\t\r\n", rune(t[0])) {
		return "'" + s
	}
	return s
}

func md(s string) string {
	s = html.EscapeString(s)
	return strings.NewReplacer("\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "|", "\\|", "\n", " ", "\r", " ").Replace(s)
}

func writeSARIF(w io.Writer, r Result, rows []reportRow) error {
	type location struct {
		path string
		line int
	}
	paths := map[string]location{}
	for _, s := range r.Sources {
		for _, f := range s.FileFindings {
			e := intelligence.Entry{Source: s.ID, Resource: output.Redact(output.Clean(f.Path)), Rule: f.RuleID, Key: fileKey(f)}
			paths[intelligence.FindingID(e)] = location{f.Path, max(1, f.Line)}
		}
	}
	ruleIDs := []string{}
	seen := map[string]bool{}
	for _, row := range rows {
		if !seen[row.Rule] {
			seen[row.Rule] = true
			ruleIDs = append(ruleIDs, row.Rule)
		}
	}
	slices.Sort(ruleIDs)
	rules := make([]map[string]any, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, map[string]any{"id": id})
	}
	results := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		level := "note"
		if row.Severity == "critical" || row.Severity == "high" {
			level = "error"
		} else if row.Severity == "medium" {
			level = "warning"
		}
		item := map[string]any{"ruleId": row.Rule, "level": level, "message": map[string]string{"text": row.Rule + " on " + row.Resource}, "partialFingerprints": map[string]string{"infraguard/v1": row.ID}, "properties": map[string]any{"accepted": row.Accepted, "evidence": row.Evidence}}
		if loc, ok := paths[row.ID]; ok && loc.path != "" && !strings.HasPrefix(loc.path, "/") && !strings.Contains(loc.path, "..") {
			uri := (&url.URL{Path: strings.ReplaceAll(loc.path, "\\", "/")}).String()
			item["locations"] = []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": uri}, "region": map[string]int{"startLine": loc.line}}}}
		}
		results = append(results, item)
	}
	doc := map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "InfraGuard", "rules": rules}}, "results": results, "properties": map[string]string{"assessment_status": r.Status}}}}
	return json.NewEncoder(w).Encode(doc)
}

var reportTemplate = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>InfraGuard assessment</title><style>
body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#172333;background:#f6f8fb}
section,header{background:white;padding:1.2rem;margin:1rem 0;border:1px solid #cbd5e1;border-radius:8px}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.55rem;border-bottom:1px solid #dce2ea;overflow-wrap:anywhere}
input,select{font:inherit;padding:.4rem}code{overflow-wrap:anywhere}.muted{color:#475569}
</style></head><body>
<header><h1>InfraGuard assessment</h1><p>Profile {{.Result.Profile}} · Status <strong>{{.Result.Status}}</strong></p>
<p class="muted">Derived presentation. The JSON report is authoritative. Configuration findings do not establish exploitability.</p>
<p>Manifest <code>{{.Result.ManifestSHA256}}</code></p></header>
<section><h2>Assessment scope and coverage</h2><table><tr><th>Source</th><th>Kind</th><th>Status</th><th>Limitations</th></tr>
{{range .Result.Sources}}<tr><td>{{.ID}} {{.Target}}</td><td>{{.Kind}}</td><td>{{.Status}}</td><td>{{.Reason}}</td></tr>{{end}}</table></section>
<section><h2>Declared asset inventory</h2><details><summary>{{len .Result.Intelligence.Assets}} assets</summary>
<table><tr><th>Source</th><th>Resource</th><th>Type</th><th>Evidence</th></tr>
{{range .Result.Intelligence.Assets}}<tr><td>{{.Source}}</td><td>{{.Resource}}</td><td>{{.Kind}}</td><td>{{.Evidence}}</td></tr>{{end}}</table></details></section>
{{with .Result.Policy}}<section><h2>Policy decision</h2><p>Blocked: {{.Blocked}} · Complete sources: {{.CompleteSourcesPercent}}% · Accepted: {{len .Accepted}} · Violations: {{len .Violations}}</p></section>{{end}}
{{with .Result.Comparison}}<section><h2>Historical comparison</h2><p>Baseline verified: {{.BaselineVerified}} · <code>{{.BaselineSHA256}}</code></p>
<table><tr><th>Finding</th><th>State</th></tr>{{range .Changes}}<tr><td>{{.ID}}</td><td>{{.State}}</td></tr>{{end}}</table></section>{{end}}
<section><h2>Prioritized findings</h2><p>{{len .Rows}} findings</p>
<label>Search <input id="query" type="search"></label> <label>Severity <select id="severity"><option value="">All</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select></label>
<table><thead><tr><th>Rule</th><th>Resource</th><th>Severity</th><th>Score</th><th>Accepted</th><th>Evidence and controls</th></tr></thead><tbody id="findings">
{{range .Rows}}<tr data-severity="{{.Severity}}"><td>{{.Rule}}</td><td>{{.Resource}}</td><td>{{.Severity}}</td><td>{{.Score}}</td><td>{{.Accepted}}</td><td>{{.Evidence}}<p>{{.Remediation}}</p>{{range .Controls}}<p>{{.Framework}} {{.Control}} · {{.Rationale}}</p>{{end}}</td></tr>{{end}}</tbody></table></section>
<script>const q=document.getElementById('query'),s=document.getElementById('severity');function filter(){for(const r of document.querySelectorAll('#findings tr')){r.hidden=!(r.textContent.toLowerCase().includes(q.value.toLowerCase())&&(!s.value||r.dataset.severity===s.value));}}q.addEventListener('input',filter);s.addEventListener('change',filter);</script>
</body></html>`))
