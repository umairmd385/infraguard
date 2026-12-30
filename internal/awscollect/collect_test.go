package awscollect

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

type key struct {
	read   netguard.AWSRead
	region string
	arg    string
}

type fake struct {
	regions  []string
	body     map[key]string
	fail     map[netguard.AWSRead]error
	rejected []netguard.AWSRead
}

func (f *fake) Identity() (string, string) {
	return "123456789012", "arn:aws:sts::123456789012:assumed-role/audit/me"
}
func (f *fake) Regions() []string { return f.regions }
func (f *fake) Reject(r netguard.AWSRead) error {
	f.rejected = append(f.rejected, r)
	return nil
}
func (f *fake) Read(_ context.Context, read netguard.AWSRead, region, arg string) ([]byte, error) {
	if err := f.fail[read]; err != nil {
		return nil, err
	}
	body, ok := f.body[key{read, region, arg}]
	if !ok {
		return nil, netguard.ErrAWSUnavailable
	}
	return []byte(body), nil
}

const trailID = "arn:aws:cloudtrail:ap-south-1:123456789012:trail/main"

// smallAccount is an account with one weakness of each kind.
func smallAccount() *fake {
	r := "ap-south-1"
	return &fake{regions: []string{r}, fail: map[netguard.AWSRead]error{}, body: map[key]string{
		{netguard.AWSCallerIdentity, r, ""}:       `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/audit/me</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`,
		{netguard.AWSS3AccountBlock, r, ""}:       `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`,
		{netguard.AWSPasswordPolicy, r, ""}:       `<GetAccountPasswordPolicyResponse><GetAccountPasswordPolicyResult><PasswordPolicy><MinimumPasswordLength>14</MinimumPasswordLength><RequireSymbols>true</RequireSymbols><RequireNumbers>true</RequireNumbers><RequireUppercaseCharacters>true</RequireUppercaseCharacters><RequireLowercaseCharacters>true</RequireLowercaseCharacters></PasswordPolicy></GetAccountPasswordPolicyResult></GetAccountPasswordPolicyResponse>`,
		{netguard.AWSAuthorizationDetails, r, ""}: `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`,
		{netguard.AWSAccountSummary, r, ""}:       `<GetAccountSummaryResponse><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry><entry><key>AccountAccessKeysPresent</key><value>1</value></entry></SummaryMap></GetAccountSummaryResult></GetAccountSummaryResponse>`,
		{netguard.AWSRegions, r, ""}:              `<DescribeRegionsResponse><regionInfo><item><regionName>ap-south-1</regionName></item><item><regionName>us-east-1</regionName></item></regionInfo></DescribeRegionsResponse>`,
		{netguard.AWSVpcs, r, ""}:                 `<DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId><isDefault>true</isDefault></item></vpcSet></DescribeVpcsResponse>`,
		{netguard.AWSSecurityGroups, r, ""}:       `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-private</groupId><vpcId>vpc-2</vpcId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>10.0.0.0/8</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo><nextToken>p2</nextToken></DescribeSecurityGroupsResponse>`,
		{netguard.AWSSecurityGroups, r, "p2"}: `<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-open</groupId><vpcId>vpc-1</vpcId><ipPermissions>` +
			`<item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>` +
			`<item><ipProtocol>tcp</ipProtocol><fromPort>8000</fromPort><toPort>8010</toPort><ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges></item>` +
			`</ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`,
		{netguard.AWSNetworkInterfaces, r, ""}: `<DescribeNetworkInterfacesResponse><networkInterfaceSet><item><groupSet><item><groupId>sg-open</groupId></item></groupSet><association><publicIp>203.0.113.7</publicIp></association></item></networkInterfaceSet></DescribeNetworkInterfacesResponse>`,
		{netguard.AWSInstances, r, ""}:         `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-1</instanceId><instanceState><name>running</name></instanceState><ipAddress>203.0.113.7</ipAddress><metadataOptions><httpTokens>optional</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item><item><instanceId>i-gone</instanceId><instanceState><name>terminated</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`,
		{netguard.AWSTrails, r, ""}:            `{"trailList":[{"Name":"main","TrailARN":"` + trailID + `","HomeRegion":"ap-south-1","IsMultiRegionTrail":true,"LogFileValidationEnabled":false}]}`,
		{netguard.AWSTrailStatus, r, trailID}:  `{"IsLogging":true}`,
	}}
}

func snapshotOf(t *testing.T, f *fake) infra.AWSSnapshot {
	t.Helper()
	raw, err := collect(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	s, err := infra.ParseAWSSnapshot(raw)
	if err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return s
}

func states(s infra.AWSSnapshot) map[string]findings.State {
	checks, _ := infra.EvaluateAWS("123456789012", []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}, s)
	out := map[string]findings.State{}
	for _, c := range checks {
		out[c.ID] = c.State
	}
	return out
}

func TestCollectionCoversItsServicesAndSaysWhatItDoesNot(t *testing.T) {
	s := snapshotOf(t, smallAccount())
	if s.RootMFAEnabled == nil || *s.RootMFAEnabled || s.RootAccessKeysActive == nil || !*s.RootAccessKeysActive {
		t.Error("account summary")
	}
	if len(s.SecurityGroups) != 1 || s.SecurityGroups[0].ID != "sg-open" || !s.SecurityGroups[0].DefaultVPC ||
		!slices.Equal(s.SecurityGroups[0].Ports, []int{22}) || len(s.SecurityGroups[0].PortRanges) != 1 ||
		*s.SecurityGroups[0].Interfaces != 1 || s.SecurityGroups[0].PublicInterfaces != 1 {
		t.Errorf("security groups: %+v", s.SecurityGroups)
	}
	if len(s.EC2Instances) != 1 || !s.EC2Instances[0].IMDSv1Enabled || !s.EC2Instances[0].PublicIP {
		t.Errorf("instances: %+v", s.EC2Instances)
	}
	if len(s.CloudTrails) != 1 || !s.CloudTrails[0].IsLogging || s.CloudTrails[0].LogFileValidation {
		t.Errorf("trails: %+v", s.CloudTrails)
	}
	m := s.Metadata
	if m.Target != "123456789012" || !slices.Equal(m.Regions, []string{"ap-south-1"}) || !slices.Equal(m.RegionsExcluded, []string{"us-east-1"}) ||
		!slices.Equal(m.Incomplete, []string{"iam_escalation_paths", "iam_users", "s3_buckets"}) {
		t.Errorf("metadata: %+v", m)
	}
	got := states(s)
	if got["aws.iam"] != findings.Fail || got["aws.vpc"] != findings.Fail {
		t.Errorf("states: %v", got)
	}
	if got["aws.s3"] == findings.Pass {
		t.Error("S3 passed without being read")
	}
}

func TestS3PreservesObservedFindingsWhenAnotherReadIsDenied(t *testing.T) {
	f := smallAccount()
	r := f.regions[0]
	f.body[key{netguard.AWSS3Buckets, r, ""}] = `<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name><BucketRegion>ap-south-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`
	f.body[key{netguard.AWSS3PublicAccessBlock, r, "test-bucket"}] = `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`
	f.fail[netguard.AWSS3PolicyStatus] = netguard.ErrAWSDenied
	s := snapshotOf(t, f)
	if len(s.S3Buckets) != 1 || s.S3Buckets[0].PublicAccessBlock == nil ||
		*s.S3Buckets[0].PublicAccessBlock || s.S3Buckets[0].PublicPolicy != nil ||
		!slices.Contains(s.Metadata.Incomplete, "s3_buckets") {
		t.Fatalf("unexpected S3 coverage: %+v %+v", s.S3Buckets, s.Metadata)
	}
	checks, fs := infra.EvaluateAWS("123456789012", []string{"aws-s3"}, s)
	if len(fs) != 1 || len(checks) != 1 || checks[0].State == findings.Pass {
		t.Fatalf("checks=%+v findings=%+v", checks, fs)
	}
}

func TestS3RejectsOutOfRegionAndRecognizesAbsentConfiguration(t *testing.T) {
	f := smallAccount()
	r := f.regions[0]
	f.body[key{netguard.AWSS3Buckets, r, ""}] = `<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`
	s := snapshotOf(t, f)
	if len(s.S3Buckets) != 0 || !slices.Contains(s.Metadata.Incomplete, "s3_buckets") {
		t.Fatal("accepted out-of-region bucket")
	}
	f.body[key{netguard.AWSS3Buckets, r, ""}] = strings.ReplaceAll(f.body[key{netguard.AWSS3Buckets, r, ""}], "us-east-1", r)
	f.fail[netguard.AWSS3PublicAccessBlock] = netguard.ErrAWSNotConfigured
	f.fail[netguard.AWSS3PolicyStatus] = netguard.ErrAWSNotConfigured
	addBucketSettings(f, r, "test-bucket")
	s = snapshotOf(t, f)
	if len(s.S3Buckets) != 1 || s.S3Buckets[0].PublicAccessBlock == nil || *s.S3Buckets[0].PublicAccessBlock ||
		s.S3Buckets[0].PublicPolicy == nil || *s.S3Buckets[0].PublicPolicy || slices.Contains(s.Metadata.Incomplete, "s3_buckets") {
		t.Fatalf("unexpected absence: %+v %+v", s.S3Buckets, s.Metadata)
	}
}

// Nothing that could not be read may look like an account with nothing in it.
func TestUnreadIsNeverSecure(t *testing.T) {
	everything := []netguard.AWSRead{netguard.AWSAccountSummary, netguard.AWSRegions, netguard.AWSVpcs, netguard.AWSSecurityGroups,
		netguard.AWSInstances, netguard.AWSNetworkInterfaces, netguard.AWSTrails, netguard.AWSTrailStatus}
	for name, breakIt := range map[string]func(*fake){
		"denied": func(f *fake) {
			for _, r := range everything {
				f.fail[r] = netguard.ErrAWSDenied
			}
		},
		"unavailable": func(f *fake) {
			for _, r := range everything {
				f.fail[r] = netguard.ErrAWSUnavailable
			}
		},
		"empty documents": func(f *fake) {
			for k := range f.body {
				if k.read != netguard.AWSCallerIdentity {
					f.body[k] = "<R/>"
				}
			}
		},
		"right root, no list": func(f *fake) {
			r := "ap-south-1"
			f.body[key{netguard.AWSAccountSummary, r, ""}] = "<GetAccountSummaryResponse/>"
			f.body[key{netguard.AWSSecurityGroups, r, ""}] = "<DescribeSecurityGroupsResponse/>"
			f.body[key{netguard.AWSInstances, r, ""}] = "<DescribeInstancesResponse/>"
			f.body[key{netguard.AWSTrails, r, ""}] = "{}"
		},
		"another operation's answer": func(f *fake) {
			r := "ap-south-1"
			f.body[key{netguard.AWSAccountSummary, r, ""}] = "<Other><GetAccountSummaryResult><SummaryMap><entry><key>AccountMFAEnabled</key><value>1</value></entry></SummaryMap></GetAccountSummaryResult></Other>"
			f.body[key{netguard.AWSSecurityGroups, r, ""}] = "<Other><securityGroupInfo/></Other>"
			f.body[key{netguard.AWSInstances, r, ""}] = "<Other><reservationSet/></Other>"
			f.fail[netguard.AWSTrails] = netguard.ErrAWSDenied
		},
		"token that loops": func(f *fake) {
			r := "ap-south-1"
			loop := "<DescribeSecurityGroupsResponse><securityGroupInfo/><nextToken>p2</nextToken></DescribeSecurityGroupsResponse>"
			f.body[key{netguard.AWSSecurityGroups, r, "p2"}] = loop
			for _, other := range []netguard.AWSRead{netguard.AWSAccountSummary, netguard.AWSInstances, netguard.AWSTrails} {
				f.fail[other] = netguard.ErrAWSDenied
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := smallAccount()
			breakIt(f)
			s := snapshotOf(t, f)
			// Each section on its own: one incomplete section must not hide another.
			for _, section := range []string{"security_groups", "ec2_instances", "cloud_trails"} {
				if !slices.Contains(s.Metadata.Incomplete, section) {
					t.Errorf("%s not named incomplete: %v", section, s.Metadata.Incomplete)
				}
			}
			if name != "token that loops" && (s.RootMFAEnabled != nil && *s.RootMFAEnabled) {
				t.Error("asserted an unread root setting")
			}
			for id, state := range states(s) {
				if state == findings.Pass {
					t.Errorf("%s passed", id)
				}
			}
		})
	}
}

func TestWrongIdentityOrAStopEndsTheCollection(t *testing.T) {
	for name, breakIt := range map[string]func(*fake){
		"other account": func(f *fake) {
			k := key{netguard.AWSCallerIdentity, "ap-south-1", ""}
			f.body[k] = strings.Replace(f.body[k], "<Account>123456789012", "<Account>999999999999", 1)
		},
		"other caller": func(f *fake) {
			k := key{netguard.AWSCallerIdentity, "ap-south-1", ""}
			f.body[k] = strings.Replace(f.body[k], "/me<", "/other<", 1)
		},
		"identity denied": func(f *fake) { f.fail[netguard.AWSCallerIdentity] = netguard.ErrAWSDenied },
		"stop midway":     func(f *fake) { f.fail[netguard.AWSInstances] = netguard.ErrAWS },
	} {
		f := smallAccount()
		breakIt(f)
		if raw, err := collect(context.Background(), f); err == nil || raw != nil {
			t.Errorf("%s: %s", name, raw)
		}
	}
	f := smallAccount()
	f.fail[netguard.AWSInstances] = netguard.ErrAWS
	if _, err := collect(context.Background(), f); !errors.Is(err, errCollection) {
		t.Error(err)
	}
}

func FuzzCollect(f *testing.F) {
	for _, body := range smallAccount().body {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		a := smallAccount()
		for k := range a.body {
			if k.read != netguard.AWSCallerIdentity {
				a.body[k] = body
			}
		}
		raw, err := collect(context.Background(), a)
		if err != nil {
			return
		}
		if !json.Valid(raw) {
			t.Fatalf("%q", raw)
		}
		if _, err := infra.ParseAWSSnapshot(raw); err != nil {
			t.Fatalf("%v: %q", err, raw)
		}
	})
}

// Without this the tests that expect no PASS would prove nothing.
func TestACleanAccountPassesWhatWasRead(t *testing.T) {
	f := smallAccount()
	r := "ap-south-1"
	f.body[key{netguard.AWSSecurityGroups, r, ""}] = "<DescribeSecurityGroupsResponse><securityGroupInfo/></DescribeSecurityGroupsResponse>"
	f.body[key{netguard.AWSInstances, r, ""}] = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"
	f.body[key{netguard.AWSTrails, r, ""}] = strings.Replace(f.body[key{netguard.AWSTrails, r, ""}], `"LogFileValidationEnabled":false`, `"LogFileValidationEnabled":true`, 1)
	got := states(snapshotOf(t, f))
	if got["aws.vpc"] != findings.Pass || got["aws.cloudtrail"] != findings.Pass {
		t.Errorf("states: %v", got)
	}
	if got["aws.iam"] == findings.Pass || got["aws.s3"] == findings.Pass {
		t.Errorf("passed what was not read: %v", got)
	}
}

func addBucketSettings(f *fake, region, bucket string) {
	for read, body := range map[netguard.AWSRead]string{
		netguard.AWSS3Policy:     `{"Version":"2012-10-17","Statement":[]}`,
		netguard.AWSS3Encryption: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
		netguard.AWSS3Versioning: `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`,
		netguard.AWSS3Logging:    `<BucketLoggingStatus><LoggingEnabled><TargetBucket>logs</TargetBucket></LoggingEnabled></BucketLoggingStatus>`,
		netguard.AWSS3Ownership:  `<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>`,
		netguard.AWSS3ACL:        `<AccessControlPolicy><AccessControlList><Grant><Grantee><ID>owner</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>`,
	} {
		f.body[key{read, region, bucket}] = body
	}
}

func TestS3SettingsObservedAndIncomplete(t *testing.T) {
	f := smallAccount()
	r := f.regions[0]
	f.body[key{netguard.AWSS3Buckets, r, ""}] = `<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name><BucketRegion>ap-south-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`
	f.fail[netguard.AWSS3PublicAccessBlock] = netguard.ErrAWSNotConfigured
	f.fail[netguard.AWSS3PolicyStatus] = netguard.ErrAWSNotConfigured
	addBucketSettings(f, r, "test-bucket")
	s := snapshotOf(t, f)
	b := s.S3Buckets[0]
	if b.EncryptionConfigured == nil || !*b.EncryptionConfigured || b.VersioningEnabled == nil || !*b.VersioningEnabled ||
		b.LoggingEnabled == nil || !*b.LoggingEnabled || b.BucketOwnerEnforced == nil || !*b.BucketOwnerEnforced ||
		b.ACLPublicGrants == nil || *b.ACLPublicGrants || slices.Contains(s.Metadata.Incomplete, "s3_buckets") {
		t.Fatalf("unexpected settings: %+v %+v", b, s.Metadata)
	}
	f.fail[netguard.AWSS3Encryption] = netguard.ErrAWSNotConfigured
	f.fail[netguard.AWSS3Versioning] = netguard.ErrAWSDenied
	f.body[key{netguard.AWSS3Logging, r, "test-bucket"}] = `<BucketLoggingStatus><LoggingEnabled/></BucketLoggingStatus>`
	f.body[key{netguard.AWSS3ACL, r, "test-bucket"}] = `<AccessControlPolicy><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`
	s = snapshotOf(t, f)
	b = s.S3Buckets[0]
	if b.EncryptionConfigured == nil || *b.EncryptionConfigured || b.VersioningEnabled != nil || b.LoggingEnabled != nil ||
		b.ACLPublicGrants == nil || !*b.ACLPublicGrants || !slices.Contains(s.Metadata.Incomplete, "s3_buckets") {
		t.Fatalf("unexpected partial settings: %+v %+v", b, s.Metadata)
	}
	_, fs := infra.EvaluateAWS("123456789012", []string{"aws-s3"}, s)
	if len(fs) < 3 {
		t.Fatalf("observed findings lost: %d", len(fs))
	}
}

func TestS3AccountBlockRequiresCompleteResponse(t *testing.T) {
	f := smallAccount()
	r := f.regions[0]
	f.body[key{netguard.AWSS3AccountBlock, r, ""}] = `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls></PublicAccessBlockConfiguration>`
	s := snapshotOf(t, f)
	if s.S3AccountPublicAccessBlock != nil || !slices.Contains(s.Metadata.Incomplete, "s3_account_public_access_block") {
		t.Fatal("partial account configuration accepted")
	}
	checks, _ := infra.EvaluateAWS("123456789012", []string{"aws-s3"}, s)
	for _, c := range checks {
		if c.ID == "aws.s3" && c.State == findings.Pass {
			t.Fatal("missing account evidence passed")
		}
	}
	f.body[key{netguard.AWSS3AccountBlock, r, ""}] = `<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>`
	s = snapshotOf(t, f)
	if s.S3AccountPublicAccessBlock == nil || *s.S3AccountPublicAccessBlock {
		t.Fatal("disabled setting ignored")
	}
	f.fail[netguard.AWSS3AccountBlock] = netguard.ErrAWSNotConfigured
	s = snapshotOf(t, f)
	if s.S3AccountPublicAccessBlock == nil || *s.S3AccountPublicAccessBlock {
		t.Fatal("absent account configuration not recorded")
	}
}

func TestS3PolicyBodyIsNotPublished(t *testing.T) {
	f := smallAccount()
	r := f.regions[0]
	f.body[key{netguard.AWSS3Buckets, r, ""}] = `<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name><BucketRegion>ap-south-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`
	addBucketSettings(f, r, "test-bucket")
	f.body[key{netguard.AWSS3Policy, r, "test-bucket"}] = `{"Statement":[{"Sid":"synthetic-sensitive-policy-value"}]}`
	s := snapshotOf(t, f)
	if s.S3Buckets[0].PolicyPresent == nil || !*s.S3Buckets[0].PolicyPresent {
		t.Fatal("policy presence missing")
	}
	raw, err := json.Marshal(s)
	if err != nil || strings.Contains(string(raw), "synthetic-sensitive-policy-value") {
		t.Fatal("policy content published")
	}
}
