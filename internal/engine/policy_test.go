package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

func check(id string, s findings.State, mandatory bool) findings.Check {
	c := findings.Check{ID: id, Target: "app.example.com", State: s, Mandatory: mandatory}
	switch s {
	case findings.NotApplicable:
		c.Reason = "asset_kind"
	case findings.Skipped:
		c.Reason = "not_implemented"
	}
	if findings.Verdict(s) { // from a completed procedure
		c.EndpointCoverage = findings.Unverified
		c.Completeness, c.Observations = findings.Complete, []findings.Observation{{ID: "one", Status: findings.Observed}}
	}
	return c
}

var finding = findings.Finding{Severity: "high", Confidence: "high"}

func TestSummarise(t *testing.T) {
	pass, open := check("a", findings.Pass, true), check("b", findings.Unknown, true)
	na := check("c", findings.NotApplicable, true)
	for name, c := range map[string]struct {
		in                          Results
		execution, outcome, covered string
	}{
		"all passed": {Results{Checks: []findings.Check{pass}}, "complete", "no_findings", "sufficient"},
		"nothing":    {Results{}, "incomplete", "undetermined", "insufficient"},
		"only n/a":   {Results{Checks: []findings.Check{na}}, "complete", "undetermined", "insufficient"},
		"mandatory unknown (AT-23)": {Results{Checks: []findings.Check{pass, pass, pass, pass, open}, MinRatio: 0.5},
			"complete", "undetermined", "insufficient"},
		"optional unknown": {Results{Checks: []findings.Check{pass, check("b", findings.Unknown, false)}, MinRatio: 0.5},
			"complete", "no_findings", "sufficient"},
		"below ratio": {Results{Checks: []findings.Check{pass, check("b", findings.Unknown, false)}, MinRatio: 0.8},
			"complete", "undetermined", "insufficient"},
		"error":   {Results{Checks: []findings.Check{pass, check("b", findings.Error, false)}}, "incomplete", "undetermined", "sufficient"},
		"skipped": {Results{Checks: []findings.Check{pass, check("b", findings.Skipped, false)}}, "incomplete", "undetermined", "sufficient"},
		"aborted": {Results{Checks: []findings.Check{pass}, Aborted: true}, "aborted", "undetermined", "sufficient"},
		"findings survive abort": {Results{Checks: []findings.Check{pass}, Findings: []findings.Finding{finding}, Aborted: true},
			"aborted", "findings", "sufficient"},
		"omitted findings": {Results{Checks: []findings.Check{pass}, Omitted: findings.Omitted{Findings: 1}},
			"incomplete", "findings", "sufficient"},
		"omitted evidence": {Results{Checks: []findings.Check{pass}, Omitted: findings.Omitted{Evidence: 1}},
			"incomplete", "undetermined", "sufficient"},
	} {
		got := Summarise(c.in)
		if got.Execution != c.execution || got.Outcome != c.outcome || got.Coverage.Status != c.covered {
			t.Errorf("%s: %s %s %s", name, got.Execution, got.Outcome, got.Coverage.Status)
		}
	}
}

// N39: nothing but a listed reason excuses a mandatory check.
func TestUnlistedReasonsAndStatesExcuseNothing(t *testing.T) {
	for name, c := range map[string]findings.Check{
		"no reason":     {ID: "x", Target: "t", State: findings.NotApplicable, Mandatory: true},
		"error text":    {ID: "x", Target: "t", State: findings.NotApplicable, Reason: "connection timed out", Mandatory: true},
		"unknown state": {ID: "x", Target: "t", State: "OK", Mandatory: true},
		"empty state":   {ID: "x", Target: "t", Mandatory: true},
	} {
		got := Summarise(Results{Checks: []findings.Check{check("a", findings.Pass, true), c}})
		if got.Coverage.Status != "insufficient" || got.Execution != "incomplete" || got.Outcome != "undetermined" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Whatever happened, the summary is one the report format accepts.
func TestEverySummaryIsAValidReport(t *testing.T) {
	states := []findings.State{findings.Pass, findings.Fail, findings.Warning, findings.Unknown,
		findings.Error, findings.Skipped, findings.NotApplicable}
	var sets [][]findings.Check
	sets = append(sets, nil)
	for _, a := range states {
		for _, b := range states {
			for _, mandatory := range []bool{false, true} {
				sets = append(sets, []findings.Check{check("a", a, mandatory), check("b", b, false)})
			}
		}
	}
	for _, checks := range sets {
		for _, ratio := range []float64{0, 0.5, 1} {
			for _, aborted := range []bool{false, true} {
				for _, omitted := range []findings.Omitted{{}, {Findings: 1}, {Evidence: 1}} {
					var behind []findings.Finding // what each FAIL and WARNING rests on
					for _, c := range checks {
						if c.State == findings.Fail || c.State == findings.Warning {
							f := found(t, c.ID, c.Target, "k")
							if c.State == findings.Warning {
								var err error
								if f, err = findings.New(findings.Input{CheckID: c.ID, CheckVersion: "1", Asset: f.Asset, Key: "k",
									State: findings.Warning, Severity: "low", Confidence: "high", Title: "t",
									Remediation: findings.Remediation{General: "g"}}); err != nil {
									t.Fatal(err)
								}
							}
							behind = append(behind, f)
						}
					}
					if len(behind) == 2 && behind[0].CheckID == behind[1].CheckID {
						behind = behind[:1] // the same check listed twice is not a valid report
					}
					s := Summarise(Results{Checks: checks, Findings: behind, MinRatio: ratio, Aborted: aborted, Omitted: omitted})
					r := findings.Report{
						SchemaVersion: findings.SchemaVersion, ToolVersion: "t", RunID: strings.Repeat("a", 32),
						Activity: "baseline", Network: "public", Modules: []string{"dns", "email", "tls", "http"},
						TrustStore: "debian-ca-certificates", TrustStoreSHA256: strings.Repeat("1", 64),
						Digests: map[string]string{"config": strings.Repeat("a", 64)},
						Policy:  findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: ratio},
						Start:   time.Unix(1, 0), End: time.Unix(2, 0), Checks: checks, Omitted: omitted, Findings: behind,
						Execution: s.Execution, Outcome: s.Outcome, Coverage: s.Coverage,
					}
					if err := r.Validate(); err != nil {
						t.Fatalf("%s: %+v", fmt.Sprint(checks, ratio, aborted, omitted), s)
					}
				}
			}
		}
	}
}

func TestExitCodePrecedence(t *testing.T) {
	done := Summary{Execution: "complete", Outcome: "no_findings", Coverage: findings.Coverage{Status: "sufficient"}}
	broke, short := done, done
	broke.Execution, short.Coverage.Status = "incomplete", "insufficient"
	both := broke
	both.Coverage.Status = "insufficient"
	aborted := done
	aborted.Execution = "aborted"
	of := func(sev, conf string) []findings.Finding {
		return []findings.Finding{{Severity: sev, Confidence: conf}}
	}
	for name, c := range map[string]struct {
		s               Summary
		found           []findings.Finding
		failOn, minimum string
		internal        bool
		want            int
	}{
		"clean":                    {done, nil, "high", "medium", false, 0},
		"internal beats all":       {both, of("critical", "high"), "high", "medium", true, 1},
		"findings beat incomplete": {both, of("high", "medium"), "high", "medium", false, 5},
		"above the threshold":      {done, of("critical", "high"), "low", "low", false, 5},
		"below severity":           {done, of("medium", "high"), "high", "medium", false, 0},
		"below confidence":         {done, of("critical", "low"), "high", "medium", false, 0},
		"info threshold":           {done, of("info", "high"), "info", "low", false, 5},
		"never":                    {done, of("critical", "high"), "never", "low", false, 0},
		"incomplete beats short":   {both, nil, "high", "medium", false, 4},
		"aborted":                  {aborted, nil, "high", "medium", false, 4},
		"insufficient":             {short, nil, "high", "medium", false, 7},
		"unknown fail_on":          {done, nil, "", "medium", false, 1},
		"unknown confidence":       {done, nil, "high", "", false, 1},
		"unknown severity":         {done, of("severe", "high"), "high", "medium", false, 1},
		"empty summary":            {Summary{}, nil, "high", "medium", false, 1},
	} {
		policy := findings.Policy{FailOn: c.failOn, FailOnMinConfidence: c.minimum}
		if got := ExitCode(c.s, c.found, policy, c.internal); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// ADR-0008 (IG-M1D-F03): an internal failure is an aborted execution, whatever
// else the checks say.
func TestInternalFailureIsAnAbortedExecution(t *testing.T) {
	r := Results{Checks: []findings.Check{check("a", findings.Pass, true)}, MinRatio: 0.5, Internal: true}
	if got := Summarise(r); got.Execution != "aborted" || got.Outcome != "undetermined" {
		t.Fatalf("%+v", got)
	}
}

// An accepted finding does not fail the gate; it excuses nothing else.
func TestExitCodeIgnoresAcceptedFindings(t *testing.T) {
	done := Summary{Execution: "complete", Outcome: "findings", Coverage: findings.Coverage{Status: "sufficient"}}
	broke, short := done, done
	broke.Execution, short.Coverage.Status = "incomplete", "insufficient"
	live := findings.Finding{Severity: "critical", Confidence: "high"}
	accepted, unknown := live, live
	accepted.Acceptance = &findings.Acceptance{ExceptionID: "EX-1"}
	unknown.Acceptance, unknown.Severity = accepted.Acceptance, "urgent"
	policy := findings.Policy{FailOn: "low", FailOnMinConfidence: "low"}
	for name, c := range map[string]struct {
		s     Summary
		found []findings.Finding
		want  int
	}{
		"accepted":               {done, []findings.Finding{accepted}, ExitOK},
		"accepted, incomplete":   {broke, []findings.Finding{accepted}, ExitIncomplete},
		"accepted, low coverage": {short, []findings.Finding{accepted}, ExitInsufficient},
		"accepted and live":      {done, []findings.Finding{accepted, live}, ExitFindings},
		"accepted but malformed": {done, []findings.Finding{unknown}, ExitInternal},
	} {
		if got := ExitCode(c.s, c.found, policy, false); got != c.want {
			t.Errorf("%s: exit %d, want %d", name, got, c.want)
		}
	}
}
