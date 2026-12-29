package infra

import (
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestPartlyReadCloudTrailsKeepTheMissingTrailFinding(t *testing.T) {
	for listed, want := range map[string]findings.State{"true": findings.Fail, "false": findings.Unknown} {
		a, err := ParseAWSSnapshot([]byte(`{"metadata":{"incomplete":["cloud_trails"],"trail_list_read":` + listed + `},"cloud_trails":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		checks, _ := EvaluateAWS("123456789012", []string{"aws-cloudtrail"}, a)
		if c := checkByID(t, checks, "aws.cloudtrail"); c.State != want || c.Completeness != findings.Partial {
			t.Errorf("listed=%s: got %s/%s", listed, c.State, c.Completeness)
		}
	}
}

func TestRegionalChecksRecordTheRegionsRead(t *testing.T) {
	a, err := ParseAWSSnapshot([]byte(`{"metadata":{"regions":["b","a"]},"s3_buckets":[],"security_groups":[],"ec2_instances":[],"cloud_trails":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, _ := EvaluateAWS("123456789012", []string{"aws-s3", "aws-vpc", "aws-cloudtrail"}, a)
	for id, want := range map[string][]string{"aws.s3": nil, "aws.vpc": {"a", "b"}, "aws.cloudtrail": {"a", "b"}} {
		if got := checkByID(t, checks, id).Regions; !slices.Equal(got, want) {
			t.Errorf("%s: regions %v", id, got)
		}
	}
}

func TestUnknownBucketBlockDoesNotInventFinding(t *testing.T) {
	s, err := ParseAWSSnapshot([]byte(`{"metadata":{"incomplete":["s3_buckets"]},"s3_buckets":[{"name":"bucket","public_policy":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, found := EvaluateAWS("123456789012", []string{"aws-s3"}, s)
	if c := checkByID(t, checks, "aws.s3"); c.Completeness != findings.Partial || c.State == findings.Pass {
		t.Fatalf("unknown block reported complete: %+v", c)
	}
	if len(found) != 1 || found[0].Key != "s3-public-policy:bucket" {
		t.Fatalf("expected only the observed public policy finding, got %+v", found)
	}
}

func TestPublishedPoliciesCoverWhatTheCollectorsRead(t *testing.T) {
	raw, role, _ := PublishedPolicies()
	if !strings.Contains(string(raw), `"s3:GetAccountPublicAccessBlock"`) {
		t.Error("IAM policy lacks s3:GetAccountPublicAccessBlock")
	}
	for _, r := range []string{`"deployments"`, `"statefulsets"`, `"daemonsets"`, `"cronjobs"`, `"jobs"`} {
		if !strings.Contains(string(role), r) {
			t.Errorf("ClusterRole lacks %s", r)
		}
	}
	if err := VerifyAWSLeastPrivilege(raw); err != nil {
		t.Error(err)
	}
	if err := VerifyK8sLeastPrivilege(role); err != nil {
		t.Error(err)
	}
}
