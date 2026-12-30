package netguard_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/awscollect"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

// The collector through the real guard: names resolved, requests signed and
// recorded, TLS verified. One service denies.
func TestAWSCollectionThroughTheGuard(t *testing.T) {
	g := netguard.AWSTestGuard(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/v20180820/configuration/publicAccessBlock" {
				if r.Host == "" || !strings.HasPrefix(r.Host, "123456789012.s3-control.") ||
					r.Header.Get("X-Amz-Account-Id") != "123456789012" || !strings.Contains(r.Header.Get("Authorization"), "/s3/aws4_request") {
					t.Error("unbound account public access block")
				}
				fmt.Fprint(w, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`)
				return
			}
			if r.Header.Get("X-Amz-Content-Sha256") == "" || !strings.Contains(r.Header.Get("Authorization"), "/s3/aws4_request") {
				t.Error("S3 request was not signed")
			}
			switch {
			case r.URL.Query().Has("bucket-region"):
				if r.URL.Query().Get("bucket-region") != "ap-south-1" {
					t.Error("unbound region")
				}
				fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name><BucketRegion>ap-south-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`)
			case r.URL.Query().Has("publicAccessBlock"):
				if r.URL.Path != "/test-bucket" || r.Header.Get("X-Amz-Expected-Bucket-Owner") != "123456789012" {
					t.Error("unbound bucket")
				}
				fmt.Fprint(w, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`)
			case r.URL.Query().Has("policyStatus"):
				fmt.Fprint(w, `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`)
			case r.URL.Query().Has("encryption"), r.URL.Query().Has("versioning"), r.URL.Query().Has("logging"), r.URL.Query().Has("ownershipControls"), r.URL.Query().Has("acl"), r.URL.Query().Has("policy"):
				if r.URL.Path != "/test-bucket" || r.Header.Get("X-Amz-Expected-Bucket-Owner") != "123456789012" {
					t.Error("unbound bucket setting")
				}
				w.WriteHeader(http.StatusForbidden)
			default:
				t.Error("unexpected S3 request")
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		body, _ := io.ReadAll(r.Body)
		action := r.Header.Get("X-Amz-Target")
		if action == "" {
			form, _ := url.ParseQuery(string(body))
			action = form.Get("Action")
		}
		switch action[strings.LastIndex(action, ".")+1:] {
		case "GetCallerIdentity":
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/audit/me</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "GetAccountSummary":
			fmt.Fprint(w, `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>1</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`)
		case "DescribeRegions":
			fmt.Fprint(w, `<DescribeRegionsResponse><regionInfo><item><regionName>ap-south-1</regionName></item></regionInfo></DescribeRegionsResponse>`)
		case "DescribeVpcs":
			fmt.Fprint(w, `<DescribeVpcsResponse><vpcSet/></DescribeVpcsResponse>`)
		case "DescribeSecurityGroups":
			fmt.Fprint(w, `<DescribeSecurityGroupsResponse><securityGroupInfo/></DescribeSecurityGroupsResponse>`)
		case "DescribeInstances":
			w.WriteHeader(http.StatusForbidden)
		case "DescribeTrails":
			fmt.Fprint(w, `{"trailList":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	raw, err := awscollect.Collect(context.Background(), g, "123456789012")
	if err != nil {
		t.Fatal(err)
	}
	s, err := infra.ParseAWSSnapshot(raw)
	if err != nil || s.RootMFAEnabled == nil || !*s.RootMFAEnabled || s.RootAccessKeysActive != nil ||
		!strings.Contains(strings.Join(s.Metadata.Incomplete, ","), "ec2_instances") || len(s.Metadata.RegionsExcluded) != 0 {
		t.Fatalf("%s %v", raw, err)
	}
	if len(s.S3Buckets) != 1 || s.S3Buckets[0].PublicPolicy == nil || !*s.S3Buckets[0].PublicPolicy {
		t.Fatalf("missing S3 policy finding: %s", raw)
	}
}
