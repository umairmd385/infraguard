package findings

import (
	"errors"
	"testing"
)

// M03: what the supervisor may not record, a stored report may not say.
func TestReportRefusesStrongerClaimsThanItsObservations(t *testing.T) {
	short := Coverage{Status: "insufficient", Applicable: 1}
	for name, mutate := range map[string]func(*Report){
		"unverified as complete": func(r *Report) { r.Checks[0].Observations[0].Status = Reported },
		"partial in a complete run": func(r *Report) {
			r.Checks[0].Completeness, r.Coverage = Partial, short
		},
		// P11: "all" is for a complete, unsampled result over a known population;
		// what may never carry it is anything else (see r11_test.go)
		"full coverage of a sample": func(r *Report) { r.Checks[0].Sampling, r.Checks[0].EndpointCoverage = "first-address", "all" },
		"no endpoint statement":     func(r *Report) { r.Checks[0].EndpointCoverage = "" },
		"sampled without a policy":  func(r *Report) { r.Checks[0].EndpointCoverage = Sampled },
		"policy said unsampled": func(r *Report) {
			r.Checks[0].Sampling = "first-address" // valid for http.response
		},
	} {
		r := valid(t)
		mutate(&r)
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("%s accepted", name)
		}
	}
	r := valid(t) // partial, reported only, findings kept, execution says so
	r.Checks[0].Completeness, r.Checks[0].Observations[0].Status = Partial, Reported
	r.Coverage, r.Execution = short, "incomplete"
	if err := r.Validate(); err != nil {
		t.Errorf("an honest partial report: %v", err)
	}
}
