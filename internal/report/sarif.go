package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

// SARIF 2.1.0, the subset InfraGuard writes.
const sarifSchema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]string `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Configuration    sarifLevel     `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties"`
	rank             int
}

type sarifLevel struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Start               string              `json:"startTimeUtc"`
	End                 string              `json:"endTimeUtc"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	RuleIndex    int                `json:"ruleIndex"`
	Level        string             `json:"level"`
	Message      sarifText          `json:"message"`
	Locations    []sarifLocation    `json:"locations"`
	Fingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions []sarifSuppression `json:"suppressions"`
	Properties   map[string]any     `json:"properties"`
}

type sarifLocation struct {
	Physical sarifPhysical  `json:"physicalLocation"`
	Logical  []sarifLogical `json:"logicalLocations"`
}

type sarifPhysical struct {
	Artifact struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn"`
		EndLine     int `json:"endLine"`
		EndColumn   int `json:"endColumn"`
	} `json:"region"`
}

type sarifLogical struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Qualified string `json:"fullyQualifiedName"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

// sarifSeverity gives the SARIF level, the order and the security-severity
// score. Info has no score: code scanning reads 0.0 as "none".
func sarifSeverity(severity string) (level string, rank int, score string) {
	switch severity {
	case "critical":
		return "error", 5, "9.5"
	case "high":
		return "error", 4, "8.0"
	case "medium":
		return "warning", 3, "5.5"
	case "low":
		return "note", 2, "2.0"
	}
	return "note", 1, ""
}

// problemKind is the part of a finding key that says what is wrong, without
// where. Scanner keys carry the template or plugin in their second part.
func problemKind(key string) string {
	parts := strings.FieldsFunc(key, func(r rune) bool { return r == ':' || r == '#' })
	if len(parts) == 0 {
		return key
	}
	switch parts[0] {
	case "nuclei", "zap", "host-insecure-sysctl":
		if len(parts) > 1 {
			return parts[0] + ":" + parts[1]
		}
	}
	return parts[0]
}

// assetURI names an asset as if it were a file, because code scanning accepts
// no result without one. The asset stays a single escaped path segment.
func assetURI(kind, asset string) string {
	segment := url.PathEscape(asset)
	if segment == "." || segment == ".." {
		segment = strings.ReplaceAll(segment, ".", "%2E")
	}
	return "infraguard/" + url.PathEscape(kind) + "/" + segment
}

// RenderSARIF validates rep as RenderHTML does and writes it as SARIF 2.1.0.
func RenderSARIF(w io.Writer, rep findings.Report, notices ...string) error {
	if err := rep.ValidateReadable(); err != nil {
		return err
	}
	return writeSARIF(w, rep, notices...)
}

func writeSARIF(w io.Writer, rep findings.Report, notices ...string) error {
	rules := []sarifRule{}
	ruleIndex := map[string]int{}
	results := []sarifResult{}
	for _, f := range rep.Findings {
		level, rank, score := sarifSeverity(f.Severity)
		kind := problemKind(f.Key)
		id := f.CheckID + "/" + kind
		impact := f.Impact
		if strings.TrimSpace(impact) == "" {
			impact = f.Title
		}
		n, ok := ruleIndex[id]
		if !ok {
			n = len(rules)
			ruleIndex[id] = n
			// A title can name one instance, so it describes a rule only where it
			// is the scanner's name for the template or plugin.
			title := f.CheckID + ": " + strings.ReplaceAll(kind, "-", " ")
			if strings.HasPrefix(kind, "nuclei:") || strings.HasPrefix(kind, "zap:") {
				title = f.Title
			}
			rule := sarifRule{ID: id, ShortDescription: sarifText{title}, FullDescription: sarifText{impact},
				Help: sarifText{f.Remediation.General}}
			for _, ref := range f.References {
				if u := safeURL(ref); u != "" {
					rule.HelpURI = u
					break
				}
			}
			rules = append(rules, rule)
		}
		// Text that differs between results of one rule is about an instance.
		if rules[n].FullDescription.Text != impact {
			rules[n].FullDescription = sarifText{rules[n].ShortDescription.Text + ". Each result says what it affects."}
		}
		if rules[n].Help.Text != f.Remediation.General {
			rules[n].Help = sarifText{"See the InfraGuard report for the remediation of each result."}
		}
		// Code scanning scores a rule, so the rule takes its worst result.
		if rank > rules[n].rank {
			rules[n].rank = rank
			rules[n].Configuration = sarifLevel{level}
			rules[n].Properties = scored(score, map[string]any{"tags": []string{"security"}})
		}

		var loc sarifLocation
		loc.Physical.Artifact.URI = assetURI(f.Asset.Kind, f.Asset.Name)
		loc.Physical.Region.StartLine, loc.Physical.Region.StartColumn = 1, 1
		loc.Physical.Region.EndLine, loc.Physical.Region.EndColumn = 1, 1
		loc.Logical = []sarifLogical{{Name: f.Asset.Name, Kind: f.Asset.Kind, Qualified: f.Asset.Kind + "/" + f.Asset.Name}}

		// Present and empty on open results: SARIF wants all or none.
		suppressions := []sarifSuppression{}
		if a := f.Acceptance; a != nil {
			suppressions = append(suppressions, sarifSuppression{Kind: "external", Status: "accepted",
				Justification: fmt.Sprintf("exception %s approved by %s, reference %s, expires %s",
					a.ExceptionID, a.ApprovedBy, a.Reference, a.NotAfter)})
		}
		results = append(results, sarifResult{
			RuleID: id, RuleIndex: n, Level: level,
			Message:   sarifText{fmt.Sprintf("%s (%s %s). %s", f.Title, f.Asset.Kind, f.Asset.Name, f.Impact)},
			Locations: []sarifLocation{loc},
			// Code scanning reads only primaryLocationLineHash.
			Fingerprints: map[string]string{"primaryLocationLineHash": f.Fingerprint, "infraguardFingerprint/v1": f.Fingerprint},
			Suppressions: suppressions,
			Properties:   scored(score, map[string]any{"severity": f.Severity, "confidence": f.Confidence, "findingId": f.ID}),
		})
	}

	ok, notes := sarifNotes(rep)
	for _, n := range quickNotices(rep, notices) {
		notes = append(notes, sarifNotification{"warning", sarifText{n}})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: "2.1.0", Runs: []sarifRun{{
		Tool: sarifTool{sarifDriver{Name: "InfraGuard", Version: rep.ToolVersion, Rules: rules}},
		Invocations: []sarifInvocation{{
			ExecutionSuccessful: ok,
			Start:               rep.Start.UTC().Format("2006-01-02T15:04:05Z"),
			End:                 rep.End.UTC().Format("2006-01-02T15:04:05Z"),
			Notifications:       notes,
		}},
		Results: results,
		Properties: map[string]string{"runId": rep.RunID, "activity": rep.Activity, "execution": rep.Execution,
			"outcome": rep.Outcome, "coverage": rep.Coverage.Status},
	}}})
}

func scored(score string, props map[string]any) map[string]any {
	if score != "" {
		props["security-severity"] = score
	}
	return props
}

// SARIFIncomplete reports whether a result missing from rep's SARIF must not be
// read as a problem that is gone.
func SARIFIncomplete(rep findings.Report) bool {
	ok, _ := sarifNotes(rep)
	return !ok
}

// sarifNotes says what the run did not assess or keep. ok is false whenever
// the absence of a result must not be read as the absence of a problem.
func sarifNotes(rep findings.Report) (ok bool, notes []sarifNotification) {
	ok = true
	add := func(level, format string, args ...any) {
		notes = append(notes, sarifNotification{level, sarifText{fmt.Sprintf(format, args...)}})
	}
	gap := func(format string, args ...any) {
		ok = false
		add("error", format, args...)
	}
	if rep.Execution != "complete" {
		gap("incomplete scan: execution=%s", rep.Execution)
	}
	if rep.Coverage.Status != "sufficient" {
		gap("incomplete scan: coverage=%s (%d of %d checks conclusive)",
			rep.Coverage.Status, rep.Coverage.Conclusive, rep.Coverage.Applicable)
	}
	for _, c := range rep.Checks {
		unassessed := c.State == findings.Unknown || c.State == findings.Error || c.State == findings.Skipped
		if unassessed || c.Completeness == findings.Partial {
			gap("not fully assessed: %s on %s: %s %s", c.ID, c.Target, c.State, c.Reason)
		}
	}
	if n := rep.Omitted.Findings; n > 0 {
		counts := make([]string, len(rep.Omitted.ByCheck))
		for i, o := range rep.Omitted.ByCheck {
			counts[i] = fmt.Sprintf("%s %s=%d", o.CheckID, o.Severity, o.Count)
		}
		gap("%d findings omitted from this report: %s", n, strings.Join(counts, ", "))
	}
	if n := rep.Omitted.Evidence; n > 0 {
		add("note", "%d evidence items omitted", n)
	}
	if len(rep.NotAssessed) > 0 {
		add("warning", "modules not selected, so not assessed: %s", strings.Join(rep.NotAssessed, ", "))
	}
	return ok, notes
}
