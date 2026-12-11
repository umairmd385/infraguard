package findings

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func complete(c *Check) {
	c.Completeness, c.Observations = Complete, []Observation{{ID: "a.example", Status: Observed}}
}

func TestReportRefusesContradictoryObservationMetadata(t *testing.T) {
	if SchemaVersion != "1.2" {
		t.Fatalf("schema %s", SchemaVersion)
	}
	data, err := json.Marshal(valid(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(data); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Report){
		"no completeness": func(r *Report) { r.Checks[0].Completeness = "" },
		"unknown value":   func(r *Report) { r.Checks[0].Completeness = "mostly" },
		"no observations": func(r *Report) { r.Checks[0].Observations = nil },
		"complete with a gap": func(r *Report) {
			r.Checks[0].Observations = append(r.Checks[0].Observations, Observation{ID: "b", Status: Incomplete, Reason: "timeout"})
		},
		"nothing observed": func(r *Report) {
			r.Checks[0].Observations = []Observation{{ID: "b", Status: Untested, Reason: "sampling"}}
		},
		"partial counted": func(r *Report) { r.Checks[0].Completeness = Partial },
		"duplicate": func(r *Report) {
			r.Checks[0].Observations = append(r.Checks[0].Observations, r.Checks[0].Observations[0])
		},
		"untested without a policy": func(r *Report) {
			r.Checks[0].Observations = append(r.Checks[0].Observations, Observation{ID: "b", Status: Untested, Reason: "sampling"})
		},
		"unapproved policy":    func(r *Report) { r.Checks[0].Sampling, r.Checks[0].EndpointCoverage = "any", Sampled },
		"observed with reason": func(r *Report) { r.Checks[0].Observations[0].Reason = "timeout" },
		"remote text":          func(r *Report) { r.Checks[0].Observations[0].ID = "Server: x y" },
		"fail without finding": func(r *Report) { r.Findings, r.Outcome = nil, "undetermined" },
		"error with scope": func(r *Report) {
			r.Findings, r.Outcome, r.Execution = nil, "undetermined", "incomplete"
			r.Checks[0].State, r.Coverage = Error, Coverage{Status: "insufficient", Applicable: 1}
		},
		"reason of another check": func(r *Report) {
			r.Findings, r.Outcome = nil, "undetermined"
			r.Checks[0] = Check{ID: "http.response", Version: "1", Target: "app.example.com", State: NotApplicable, Reason: "no_dkim_selectors_declared"}
			r.Coverage = Coverage{Status: "insufficient"}
		},
	} {
		r := valid(t)
		mutate(&r)
		if err := r.Validate(); !errors.Is(err, ErrReport) {
			t.Errorf("%s accepted", name)
		}
	}
	r := valid(t) // partial with a finding: kept, and not conclusive
	r.Checks[0].Completeness, r.Coverage = Partial, Coverage{Status: "insufficient", Applicable: 1}
	r.Execution = "incomplete"
	if err := r.Validate(); err != nil {
		t.Errorf("a partial finding: %v", err)
	}
}

// Older reports stay readable and are given no completeness they never had.
func TestLegacyReportsHaveNoObservationClaims(t *testing.T) {
	for _, version := range []string{"1.0", "1.1"} {
		r := valid(t)
		r.SchemaVersion = version
		r.Checks[0].Completeness, r.Checks[0].Observations, r.Checks[0].EndpointCoverage = "", nil, ""
		if version == "1.0" {
			r.TrustStore, r.TrustStoreSHA256 = "system", ""
		}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(data)
		if err != nil || got.Checks[0].Completeness != "" {
			t.Errorf("%s: %v", version, err)
		}
		claimed := strings.Replace(string(data), `"mandatory":true`, `"mandatory":true,"completeness":"complete"`, 1)
		if _, err := Decode([]byte(claimed)); !errors.Is(err, ErrReport) {
			t.Errorf("%s claiming completeness: %v", version, err)
		}
	}
}
