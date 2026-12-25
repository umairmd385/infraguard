package infra

import (
	"slices"
	"testing"
)

// A narrowed run names what it left out, on the checks that depend on regions.
func TestExcludedRegionsAreRecorded(t *testing.T) {
	s, err := ParseAWSSnapshot([]byte(`{"metadata":{"regions":["eu-west-1"],"regions_excluded":["us-east-1","ap-south-1"],"world_ports_complete":true},"security_groups":[],"ec2_instances":[],"cloud_trails":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := EvaluateAWS("123456789012", []string{"aws-vpc", "aws-cloudtrail"}, s)
	for _, c := range checks {
		if !slices.Equal(c.RegionsExcluded, []string{"ap-south-1", "us-east-1"}) {
			t.Errorf("%s: %v", c.ID, c.RegionsExcluded)
		}
	}
}
