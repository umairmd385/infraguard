package history

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

func mkReport(t *testing.T, runByte string, start time.Time, execution, outcome string, checks []findings.Check, finds []findings.Finding) findings.Report {
	t.Helper()
	conclusive, applicable := 0, 0
	for _, c := range checks {
		if c.State == findings.NotApplicable {
			continue
		}
		applicable++
		if (c.State == findings.Pass || c.State == findings.Fail || c.State == findings.Warning) &&
			(c.Completeness == "" || c.Completeness == findings.Complete) {
			conclusive++
		}
	}
	ratio := 0.0
	if applicable > 0 {
		ratio = float64(conclusive) / float64(applicable)
	}
	status := "sufficient"
	if applicable == 0 || ratio < 0.8 {
		status = "insufficient"
	}
	return findings.Report{
		SchemaVersion:    findings.SchemaVersion,
		ToolVersion:      "dev",
		RunID:            strings.Repeat(runByte, 16),
		Activity:         "baseline",
		Network:          "public",
		TrustStore:       "debian-ca-certificates",
		TrustStoreSHA256: strings.Repeat("1", 64),
		Modules:          []string{"dns", "email", "tls", "http"},
		Digests:          map[string]string{"config": strings.Repeat("0", 64)},
		Policy:           findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:            start,
		End:              start.Add(time.Second),
		Execution:        execution,
		Outcome:          outcome,
		Coverage:         findings.Coverage{Status: status, Conclusive: conclusive, Applicable: applicable, Ratio: ratio},
		Checks:           checks,
		Findings:         finds,
	}
}

func mkFinding(t *testing.T, checkID, key, sev, title string) findings.Finding {
	t.Helper()
	f, err := findings.New(findings.Input{
		CheckID:      checkID,
		CheckVersion: "1",
		Key:          key,
		Asset:        findings.Asset{Kind: "domain", Name: "app.example.com"},
		State:        findings.Fail,
		Severity:     sev,
		Confidence:   "high",
		Title:        title,
		Impact:       "Security gap.",
		Verification: "Re-run audit.",
		Remediation:  findings.Remediation{General: "Fix configuration."},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func passCheck(id string) findings.Check {
	return findings.Check{
		ID: id, Version: "1", Target: "app.example.com", State: findings.Pass,
		Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
		Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}},
	}
}

func failCheck(id string) findings.Check {
	c := passCheck(id)
	c.State = findings.Fail
	return c
}

// M6 Exit Gate: incomplete runs, omitted findings, and non-passing/missing checks
// must never mark previous findings as fixed (F10).
func TestIncompleteAndPartialRunsNeverReportFixed(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	fTLS := mkFinding(t, "tls.protocols", "tls10-accepted", "high", "TLS 1.0 accepted")
	prev := mkReport(t, "aa", t0, "complete", "findings", []findings.Check{failCheck("tls.protocols")}, []findings.Finding{fTLS})

	cases := []struct {
		name       string
		mutateCurr func(*findings.Report)
		wantReason string
	}{
		{
			name: "run incomplete even when matching check passed",
			mutateCurr: func(r *findings.Report) {
				r.Execution = "incomplete"
				r.Outcome = "undetermined"
				r.Checks = []findings.Check{passCheck("tls.protocols"), {ID: "http.response", Version: "1", Target: "app.example.com", State: findings.Skipped, Reason: "timeout"}}
				r.Coverage = findings.Coverage{Status: "insufficient", Conclusive: 1, Applicable: 2, Ratio: 0.5}
			},
			wantReason: "run_incomplete",
		},
		{
			name: "run aborted",
			mutateCurr: func(r *findings.Report) {
				r.Execution = "aborted"
				r.Outcome = "undetermined"
				r.Checks = []findings.Check{passCheck("tls.protocols")}
			},
			wantReason: "run_aborted",
		},
		{
			name: "findings omitted due to caps",
			mutateCurr: func(r *findings.Report) {
				r.Execution = "incomplete"
				r.Outcome = "findings"
				r.Omitted.Findings = 1
			},
			wantReason: "run_incomplete",
		},
		{
			name: "matching check missing from current scope",
			mutateCurr: func(r *findings.Report) {
				r.Checks = []findings.Check{passCheck("dns.resolution")}
			},
			wantReason: "check_missing",
		},
		{
			name: "matching check not applicable",
			mutateCurr: func(r *findings.Report) {
				r.Outcome = "undetermined"
				r.Checks = []findings.Check{{ID: "tls.protocols", Version: "1", Target: "app.example.com", State: findings.NotApplicable, Reason: "no_https_listener_declared"}}
				r.Coverage = findings.Coverage{Status: "insufficient", Conclusive: 0, Applicable: 0, Ratio: 0}
			},
			wantReason: "check_not_applicable",
		},
		{
			name: "matching check skipped",
			mutateCurr: func(r *findings.Report) {
				r.Execution = "incomplete"
				r.Outcome = "undetermined"
				r.Checks = []findings.Check{{ID: "tls.protocols", Version: "1", Target: "app.example.com", State: findings.Skipped, Reason: "cancelled"}}
				r.Coverage = findings.Coverage{Status: "insufficient", Conclusive: 0, Applicable: 1, Ratio: 0}
			},
			wantReason: "run_incomplete",
		},
		{
			name: "matching check unknown on complete run (legacy 1.1 incomplete-observation edge)",
			mutateCurr: func(r *findings.Report) {
				r.Outcome = "undetermined"
				r.Checks = []findings.Check{{ID: "tls.protocols", Version: "1", Target: "app.example.com", State: findings.Unknown,
					Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
					Observations: []findings.Observation{{ID: "app.example.com", Status: findings.Observed}}}}
				r.Coverage = findings.Coverage{Status: "insufficient", Conclusive: 0, Applicable: 1, Ratio: 0}
			},
			wantReason: "check_unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			curr := mkReport(t, "bb", t0.Add(time.Hour), "complete", "no_findings", []findings.Check{passCheck("tls.protocols")}, nil)
			tc.mutateCurr(&curr)
			if err := curr.ValidateReadable(); err != nil {
				t.Fatalf("invalid test fixture curr: %v", err)
			}
			comp, err := Compare(prev, curr)
			if err != nil {
				t.Fatalf("Compare error: %v", err)
			}
			if comp.Summary.Fixed != 0 || len(comp.Fixed) != 0 {
				t.Fatalf("incomplete/unverified run marked finding as fixed: %+v", comp.Fixed)
			}
			if comp.Summary.Indeterminate != 1 || comp.Indeterminate[0].Reason != tc.wantReason {
				t.Fatalf("indeterminate=%+v, want reason %q", comp.Indeterminate, tc.wantReason)
			}
		})
	}

	// Partial progress inside a complete check: fixing 1 of 2 findings in tls.protocols marks the resolved one Fixed.
	fTLS11 := mkFinding(t, "tls.protocols", "tls11-accepted", "medium", "TLS 1.1 accepted")
	prevTwo := mkReport(t, "dd", t0, "complete", "findings", []findings.Check{failCheck("tls.protocols")}, []findings.Finding{fTLS, fTLS11})
	currOne := mkReport(t, "ee", t0.Add(time.Hour), "complete", "findings", []findings.Check{failCheck("tls.protocols")}, []findings.Finding{fTLS11})
	partialComp, err := Compare(prevTwo, currOne)
	if err != nil {
		t.Fatal(err)
	}
	if partialComp.Summary.Fixed != 1 || partialComp.Summary.Persistent != 1 || partialComp.Fixed[0].Key != "tls10-accepted" {
		t.Fatalf("expected resolved sub-finding Fixed while sibling stays Persistent, got %+v", partialComp.Summary)
	}

	// Direct check of check_error / check_partial / check_skipped helpers on synthetic non-run reasons.
	if got := missingReason(currOne, findings.Check{ID: "tls.protocols", State: findings.Error, Completeness: findings.Complete}); got != "check_error" {
		t.Fatalf("check_error got %q", got)
	}
	if got := missingReason(currOne, findings.Check{ID: "tls.protocols", State: findings.Pass, Completeness: findings.Partial}); got != "check_partial" {
		t.Fatalf("check_partial got %q", got)
	}
	if got := missingReason(currOne, findings.Check{ID: "tls.protocols", State: findings.Skipped, Completeness: findings.Complete}); got != "check_skipped" {
		t.Fatalf("check_skipped got %q", got)
	}

	// Only complete current run with conclusive PASS marks the finding fixed.
	cleanCurr := mkReport(t, "cc", t0.Add(2*time.Hour), "complete", "no_findings", []findings.Check{passCheck("tls.protocols")}, nil)
	comp, err := Compare(prev, cleanCurr)
	if err != nil {
		t.Fatal(err)
	}
	if comp.Summary.Fixed != 1 || comp.Summary.Indeterminate != 0 || comp.Summary.Regression {
		t.Fatalf("expected 1 fixed and 0 indeterminate, got %+v", comp.Summary)
	}
}

// T35/N35: diff refuses schema downgrade (1.2 -> 1.1 or 1.0).
func TestCompareRefusesSchemaDowngrade(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	prev := mkReport(t, "aa", t0, "complete", "no_findings", []findings.Check{passCheck("dns.resolution")}, nil)
	curr := mkReport(t, "bb", t0.Add(time.Hour), "complete", "no_findings", []findings.Check{{
		ID: "dns.resolution", Version: "1", Target: "app.example.com", State: findings.Pass,
	}}, nil)
	curr.SchemaVersion = "1.1"
	if _, err := Compare(prev, curr); !errors.Is(err, ErrSchemaDowngrade) {
		t.Fatalf("1.2 -> 1.1 got %v, want ErrSchemaDowngrade", err)
	}
	// Upgrading 1.1 -> 1.2 is permitted.
	if comp, err := Compare(curr, prev); err != nil || comp.Current.RunID != prev.RunID {
		t.Fatalf("1.1 -> 1.2 upgrade refused: %v", err)
	}
}

func TestCompareClassifiesNewPersistentAndEscapesHTML(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	fSame := mkFinding(t, "http.response", "hsts-missing", "medium", "HSTS missing")
	fNew := mkFinding(t, "dns.caa", "caa-missing", "low", `<script>alert(9)</script>`)
	prev := mkReport(t, "aa", t0, "complete", "findings", []findings.Check{failCheck("http.response"), passCheck("dns.caa")}, []findings.Finding{fSame})
	curr := mkReport(t, "bb", t0.Add(time.Hour), "complete", "findings", []findings.Check{failCheck("http.response"), failCheck("dns.caa")}, []findings.Finding{fSame, fNew})

	comp, err := Compare(prev, curr)
	if err != nil {
		t.Fatal(err)
	}
	if comp.Summary.New != 1 || comp.Summary.Persistent != 1 || !comp.Summary.Regression || len(comp.CheckChanges) != 1 {
		t.Fatalf("unexpected comparison: %+v", comp)
	}
	var htmlBuf bytes.Buffer
	if err := RenderHTML(&htmlBuf, comp); err != nil {
		t.Fatal(err)
	}
	html := htmlBuf.String()
	if strings.Contains(html, "<script>alert(9)</script>") || !strings.Contains(html, "&lt;script&gt;alert(9)&lt;/script&gt;") {
		t.Fatalf("HTML diff XSS escaping failed: %s", html)
	}
	var txtBuf, jsonBuf, histTxt, histJSON bytes.Buffer
	if err := RenderText(&txtBuf, comp); err != nil || !strings.Contains(txtBuf.String(), "NEW") {
		t.Fatalf("RenderText failed: %v %s", err, txtBuf.String())
	}
	if err := RenderJSON(&jsonBuf, comp); err != nil || !strings.Contains(jsonBuf.String(), `"regression": true`) {
		t.Fatalf("RenderJSON failed: %v %s", err, jsonBuf.String())
	}
	// RenderHistoryText must not panic on short/empty digest and must strip control chars.
	recs := []RunRecord{
		{RunID: strings.Repeat("aa", 16), Published: true, Digest: "abc", Activity: "baseline", Network: "public", Start: t0, Execution: "complete", Outcome: "no_findings", Coverage: findings.Coverage{Status: "sufficient"}},
		{RunID: strings.Repeat("bb", 16), Published: false, Reason: "bad\x1b[31mledger"},
	}
	if err := RenderHistoryText(&histTxt, recs); err != nil || !strings.Contains(histTxt.String(), "digest=abc") || strings.Contains(histTxt.String(), "\x1b") {
		t.Fatalf("RenderHistoryText failed: %v %q", err, histTxt.String())
	}
	if err := RenderHistoryJSON(&histJSON, recs); err != nil || !strings.Contains(histJSON.String(), "UNVERIFIED") && !strings.Contains(histJSON.String(), `"published": false`) {
		t.Fatalf("RenderHistoryJSON failed: %v %s", err, histJSON.String())
	}
}

func TestDiffTreatsAcceptedNewAsNoRegressionAndLapsedAsRegression(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	live := mkFinding(t, "http.response", "hsts-missing", "medium", "HSTS missing")
	accepted := live
	accepted.Acceptance = &findings.Acceptance{ExceptionID: "EX-1", NotAfter: "2027-01-01T00:00:00Z", ApprovedBy: "lead", Reference: "T-1"}
	other := mkFinding(t, "dns.caa", "caa-missing", "low", "CAA missing")

	report := func(run string, at time.Time, finds ...findings.Finding) findings.Report {
		httpCheck := passCheck("http.response")
		if len(finds) > 0 {
			httpCheck = failCheck("http.response")
		}
		outcome := "no_findings"
		if len(finds) > 0 {
			outcome = "findings"
		}
		r := mkReport(t, run, at, "complete", outcome, []findings.Check{httpCheck}, finds)
		r.Digests["exceptions"] = strings.Repeat("2", 64)
		return r
	}
	none := report("aa", t0)
	wasAccepted := report("bb", t0, accepted)

	cases := []struct {
		name             string
		prev, curr       findings.Report
		regression       bool
		accepted, lapsed int
	}{
		{"new accepted", none, report("cc", t0.Add(time.Hour), accepted), false, 1, 0},
		{"lapsed", wasAccepted, report("cc", t0.Add(time.Hour), live), true, 0, 1},
		{"still accepted", wasAccepted, report("cc", t0.Add(time.Hour), accepted), false, 1, 0},
		{"newly accepted", report("bb", t0, live), report("cc", t0.Add(time.Hour), accepted), false, 1, 0},
	}
	for _, tc := range cases {
		comp, err := Compare(tc.prev, tc.curr)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		s := comp.Summary
		if s.Regression != tc.regression || s.Accepted != tc.accepted || s.Lapsed != tc.lapsed || s.Fixed != 0 || len(comp.Fixed) != 0 {
			t.Errorf("%s: %+v", tc.name, s)
		}
		for _, p := range comp.Persistent {
			if p.AcceptanceLapsed != (tc.lapsed == 1) {
				t.Errorf("%s: AcceptanceLapsed=%t", tc.name, p.AcceptanceLapsed)
			}
		}
		var text, html bytes.Buffer
		if err := errors.Join(RenderText(&text, comp), RenderHTML(&html, comp)); err != nil {
			t.Fatal(err)
		}
		counts := fmt.Sprintf("accepted=%d lapsed=%d", tc.accepted, tc.lapsed)
		if !strings.Contains(text.String(), counts) {
			t.Errorf("%s: text missing %q:\n%s", tc.name, counts, text.String())
		}
		for _, want := range []string{fmt.Sprintf("Accepted=%d", tc.accepted), fmt.Sprintf("Lapsed=%d", tc.lapsed)} {
			if !strings.Contains(html.String(), want) {
				t.Errorf("%s: html missing %q", tc.name, want)
			}
		}
		for out, body := range map[string]string{"text": text.String(), "html": html.String()} {
			if got := strings.Contains(body, "acceptance lapsed"); got != (tc.lapsed == 1) {
				t.Errorf("%s: %s lapsed mark=%t", tc.name, out, got)
			}
			if got := strings.Contains(body, "accepted by EX-1"); got != (tc.accepted == 1) {
				t.Errorf("%s: %s accepted mark=%t", tc.name, out, got)
			}
		}
	}

	// A live new finding is a regression even beside an accepted one.
	curr := report("cc", t0.Add(time.Hour), accepted, other)
	curr.Checks = append(curr.Checks, failCheck("dns.caa"))
	curr.Coverage = findings.Coverage{Status: "sufficient", Conclusive: 2, Applicable: 2, Ratio: 1}
	comp, err := Compare(none, curr)
	if err != nil {
		t.Fatal(err)
	}
	if !comp.Summary.Regression || comp.Summary.Accepted != 1 {
		t.Errorf("mixed: %+v", comp.Summary)
	}
}
