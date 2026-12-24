package history

import (
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// A finding in a region that was not read again is not fixed.
func TestNarrowedRegionCoverageIsIndeterminate(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := mkFinding(t, "aws.vpc", "vpc-open-all-ports:sg-1", "critical", "open")
	check := func(state findings.State, regions ...string) findings.Check {
		return findings.Check{ID: "aws.vpc", Version: "1", Target: f.Asset.Name, State: state, Regions: regions,
			Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
			Observations: []findings.Observation{{ID: "snapshot:aws", Status: findings.Observed}}}
	}
	report := func(run string, c findings.Check, finds ...findings.Finding) findings.Report {
		outcome := "no_findings"
		if len(finds) > 0 {
			outcome = "findings"
		}
		r := mkReport(t, run, t0, "complete", outcome, []findings.Check{c}, finds)
		r.Activity, r.Network = "cloud", "offline"
		r.Modules = []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}
		return r
	}
	for name, tc := range map[string]struct {
		prev, curr []string
		reason     string
	}{
		"same":         {[]string{"a", "b"}, []string{"b", "a"}, ""},
		"grown":        {[]string{"a"}, []string{"a", "b"}, ""},
		"shrunk":       {[]string{"a", "b"}, []string{"a"}, "region_coverage_reduced"},
		"replaced":     {[]string{"a"}, []string{"b"}, "region_coverage_reduced"},
		"old previous": {nil, []string{"a"}, "region_coverage_unknown"},
		"no current":   {[]string{"a"}, nil, "region_coverage_unknown"},
	} {
		c, err := Compare(report("aa", check(findings.Fail, tc.prev...), f), report("bb", check(findings.Pass, tc.curr...)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tc.reason == "" && len(c.Fixed) != 1 ||
			tc.reason != "" && (len(c.Fixed) != 0 || len(c.Indeterminate) != 1 || c.Indeterminate[0].Reason != tc.reason) {
			t.Errorf("%s: fixed=%d indeterminate=%v", name, len(c.Fixed), c.Indeterminate)
		}
	}
}
