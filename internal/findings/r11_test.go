package findings

import (
	"errors"
	"testing"
)

func TestAllEndpointsIsClaimedOnlyByACompleteUnsampledResult(t *testing.T) {
	ok := valid(t)
	ok.Checks[0].EndpointCoverage = AllEndpoints
	if err := ok.Validate(); err != nil {
		t.Fatalf("a complete result of a known population: %v", err)
	}
	for name, mutate := range map[string]func(*Report){
		"partial": func(r *Report) {
			r.Checks[0].Completeness = Partial
			r.Execution, r.Coverage = "incomplete", Coverage{Status: "insufficient", Applicable: 1}
		},
		"sampled": func(r *Report) { r.Checks[0].Sampling = "first-address" },
		"untested": func(r *Report) {
			r.Checks[0].Observations = append(r.Checks[0].Observations, Observation{ID: "b.example", Status: Untested, Reason: "sampling"})
		},
		"reported": func(r *Report) { r.Checks[0].Observations[0].Status = Reported },
	} {
		r := valid(t)
		r.Checks[0].EndpointCoverage = AllEndpoints
		mutate(&r)
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOnlyAnObservedAbsenceNeedsEvidenceToBeNotApplicable(t *testing.T) {
	if !NeedsObservation("no_zone_data_at_name") {
		t.Error("an absence seen on the wire")
	}
	for _, r := range []string{"asset_kind", "no_dkim_selectors_declared", "no_https_listener_declared", "no_mx", "", "timed out"} {
		if NeedsObservation(r) {
			t.Errorf("%q", r)
		}
	}
}
