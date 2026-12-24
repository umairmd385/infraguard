// Package engine supervises an assessment. It decides; it neither touches the
// network nor writes anything (ADR-0002, 0008).
package engine

import (
	"slices"

	"github.com/umairmd385/infraguard/internal/findings"
)

// Results is everything the checks of one run produced.
type Results struct {
	Checks   []findings.Check
	Findings []findings.Finding
	Omitted  findings.Omitted
	MinRatio float64 // policy.min_conclusive_ratio
	Aborted  bool    // cancelled, revoked, expired or an internal failure
	Internal bool    // a check panicked: exit 1
	// InputDigests are the SHA-256 of local inputs the run evaluated, added to
	// the report's digests.
	InputDigests map[string]string
}

// Summary is the three dimensions of ADR-0008.
type Summary struct {
	Execution, Outcome string
	Coverage           findings.Coverage
}

// Summarise decides them. Anything unrecognised counts against the run.
func Summarise(r Results) Summary {
	broken := len(r.Checks) == 0 || r.Omitted.Findings > 0 || r.Omitted.Evidence > 0
	mandatoryOpen := false
	var c findings.Coverage
	for _, check := range r.Checks {
		switch check.State {
		case findings.Pass, findings.Fail, findings.Warning:
			if check.Conclusive() {
				c.Conclusive++
			} else {
				mandatoryOpen = mandatoryOpen || check.Mandatory
			}
		case findings.NotApplicable:
			if findings.NotApplicableFor(check.ID, check.Reason) {
				continue // not applicable, so not counted
			}
			broken, mandatoryOpen = true, mandatoryOpen || check.Mandatory
		case findings.Unknown:
			mandatoryOpen = mandatoryOpen || check.Mandatory
		default: // ERROR, SKIPPED and anything else
			broken, mandatoryOpen = true, mandatoryOpen || check.Mandatory
		}
		// A procedure that did not complete is incomplete execution, whatever
		// the ratio says (ADR-0008, P9-R1).
		broken = broken || findings.Verdict(check.State) && check.Completeness != findings.Complete
		c.Applicable++
	}
	if c.Applicable > 0 {
		c.Ratio = float64(c.Conclusive) / float64(c.Applicable)
	}
	c.Status = "insufficient"
	if c.Applicable > 0 && c.Ratio >= r.MinRatio && !mandatoryOpen {
		c.Status = "sufficient"
	}

	s := Summary{Execution: "complete", Outcome: "undetermined", Coverage: c}
	switch {
	case r.Aborted || r.Internal: // ADR-0008: an internal failure aborts
		s.Execution = "aborted"
	case broken:
		s.Execution = "incomplete"
	}
	switch {
	case len(r.Findings) > 0 || r.Omitted.Findings > 0:
		s.Outcome = "findings"
	case s.Execution == "complete" && c.Status == "sufficient":
		s.Outcome = "no_findings"
	}
	return s
}

// Exit codes decided after execution (docs/reference/CLI-REFERENCE.md, Exit Codes).
const (
	ExitOK           = 0
	ExitInternal     = 1
	ExitIncomplete   = 4
	ExitFindings     = 5
	ExitInsufficient = 7
)

// Ascending.
var (
	severities  = []string{"info", "low", "medium", "high", "critical"}
	confidences = []string{"low", "medium", "high"}
)

// ExitCode applies the order 1, 5, 4, 7, 0. An accepted finding does not fail
// the policy, and changes nothing else. A value it does not know is an
// internal failure, never success.
func ExitCode(s Summary, found []findings.Finding, p findings.Policy, internal bool) int {
	threshold := slices.Index(severities, p.FailOn)
	minimum := slices.Index(confidences, p.FailOnMinConfidence)
	if internal || minimum < 0 || threshold < 0 && p.FailOn != "never" {
		return ExitInternal
	}
	failed := false
	for _, f := range found {
		severity, confidence := slices.Index(severities, f.Severity), slices.Index(confidences, f.Confidence)
		if severity < 0 || confidence < 0 {
			return ExitInternal
		}
		failed = failed || f.Acceptance == nil && p.FailOn != "never" && severity >= threshold && confidence >= minimum
	}
	switch {
	case failed:
		return ExitFindings
	case s.Execution == "incomplete" || s.Execution == "aborted":
		return ExitIncomplete
	case s.Execution != "complete":
		return ExitInternal
	case s.Coverage.Status == "insufficient":
		return ExitInsufficient
	case s.Coverage.Status != "sufficient":
		return ExitInternal
	}
	return ExitOK
}
