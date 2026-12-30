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
}
