package engine

import (
	"slices"

	"example.invalid/infraguard/internal/findings"
)

// Scope is what a check is expected to observe on one target. It comes from the
// supervisor's side, never from the check.
type Scope struct {
	Expected      []string // members of the approved procedure
	Untested      []string // available, and left out by the sampling policy
	Sampling      string   // the approved policy that leaves them out
	NotApplicable string   // an independently established reason
	// Verified reports that the supervisor's side holds evidence, other than the
	// check's word, that a member was observed. nil: it holds none.
	Verified func(member string) bool
	// PopulationKnown: the guard's own evidence lists every endpoint, so that
	// nothing outside Expected and Untested exists.
	PopulationKnown bool
	// NotApplicableBasis names members whose guard-observed outcome is the
	// absence that justifies a reason resting on an observation.
	NotApplicableBasis []string
}

// consistent refuses a scope that contradicts itself or names a policy that does
// not apply to the check.
func (s *Scope) consistent(checkID string) bool {
	if s.NotApplicable != "" {
		return len(s.Expected) == 0 && len(s.Untested) == 0 && s.Sampling == "" && !s.PopulationKnown &&
			(len(s.NotApplicableBasis) > 0) == findings.NeedsObservation(s.NotApplicable)
	}
	if len(s.NotApplicableBasis) > 0 {
		return false
	}
	members := slices.Concat(s.Expected, s.Untested)
	slices.Sort(members)
	return len(s.Expected) > 0 && len(members) <= findings.MaxObservations &&
		len(slices.Compact(members)) == len(s.Expected)+len(s.Untested) && !slices.Contains(members, "") &&
		(s.Sampling == "" && len(s.Untested) == 0 || findings.SamplingApplies(s.Sampling, checkID))
}
