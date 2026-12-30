package awscollect

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

func TestIAMPolicySignals(t *testing.T) {
	cases := []struct {
		doc      string
		trust    bool
		want     string
		complete bool
	}{
		{`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`, false, "wildcard-admin", true},
		{url.PathEscape(`{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::123456789012:role/a","Condition":{"StringEquals":{"x":"a+b"}}},{"Effect":"Deny","Action":"*","Resource":"*"}]}`), false, "sensitive-action", true},
		{`{"Statement":{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}}`, true, "broad-trust", true},
		{`{"Statement":{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}}`, false, "", false},
		{"invalid", false, "", false},
	}
	for _, tc := range cases {
		obs, ok := policySignals(tc.doc, tc.trust)
		if ok != tc.complete || tc.want != "" && (len(obs) == 0 || obs[0].Signal != tc.want) {
			t.Fatalf("%s: %+v %v", tc.doc, obs, ok)
		}
		if tc.want == "sensitive-action" && (!obs[0].Conditional || !obs[0].PolicyHasDeny) {
			t.Fatal(obs)
		}
	}
}

func TestIAMPosturePaginationAndMissingPolicies(t *testing.T) {
	f := smallAccount()
	r := f.regions[0]
	f.body[key{netguard.AWSLoginProfile, r, "alice"}] = `<GetLoginProfileResponse><GetLoginProfileResult><LoginProfile><UserName>alice</UserName></LoginProfile></GetLoginProfileResult></GetLoginProfileResponse>`
	f.body[key{netguard.AWSMFADevices, r, "alice"}] = `<ListMFADevicesResponse><ListMFADevicesResult><MFADevices/><IsTruncated>false</IsTruncated></ListMFADevicesResult></ListMFADevicesResponse>`
	f.body[key{netguard.AWSAccessKeys, r, "alice"}] = `<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><UserName>alice</UserName><Status>Active</Status><CreateDate>2020-01-01T00:00:00Z</CreateDate><AccessKeyId>SYNTHETIC_SECRET</AccessKeyId></member></AccessKeyMetadata><IsTruncated>false</IsTruncated></ListAccessKeysResult></ListAccessKeysResponse>`
	f.body[key{netguard.AWSAuthorizationDetails, r, ""}] = `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><UserDetailList><member><UserName>alice</UserName><Arn>arn:aws:iam::123456789012:user/alice</Arn><GroupList><member>admins</member></GroupList></member></UserDetailList><IsTruncated>true</IsTruncated><Marker>next</Marker></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`
	doc := url.PathEscape(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`)
	f.body[key{netguard.AWSAuthorizationDetails, r, "next"}] = `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><GroupDetailList><member><GroupName>admins</GroupName><Arn>arn:aws:iam::123456789012:group/admins</Arn><GroupPolicyList><member><PolicyName>full</PolicyName><PolicyDocument>` + doc + `</PolicyDocument></member></GroupPolicyList></member></GroupDetailList><IsTruncated>false</IsTruncated></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`
	raw, err := collect(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SYNTHETIC_SECRET") {
		t.Fatal("key identifier leaked")
	}
	if !strings.Contains(string(raw), `"signal":"wildcard-admin"`) || !strings.Contains(string(raw), `"arn:aws:iam::123456789012:group/admins"`) {
		t.Fatalf("%s", raw)
	}
	snap, err := infra.ParseAWSSnapshot(raw)
	if err != nil || snap.IAMPosture == nil || len(snap.IAMPosture.Principals) != 2 {
		t.Fatalf("%s %v", raw, err)
	}
	user := snap.IAMPosture.Principals[1]
	if user.ConsoleAccess == nil || !*user.ConsoleAccess || user.MFADevices == nil || *user.MFADevices != 0 ||
		user.OldActiveKeys == nil || *user.OldActiveKeys != 1 {
		t.Fatalf("credential metadata: %+v", user)
	}
	f.body[key{netguard.AWSAuthorizationDetails, r, "next"}] = `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><IsTruncated>true</IsTruncated><Marker>next</Marker></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`
	raw, err = collect(context.Background(), f)
	if err != nil || !strings.Contains(string(raw), `"iam_posture"`) {
		t.Fatalf("missing incomplete marker: %s %v", raw, err)
	}
}
