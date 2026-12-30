package netguard

// The one AWS account a grant pins (ADR-0021). The guard holds the keys, derives
// every host name itself and writes every request: a caller chooses one of the
// reads below, an approved region and, where the read takes one, the service's
// own page token or a trail of the bound account.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/clusterbind"
)

// AWSRead names one of the reads a pinned account connection can make.
type AWSRead int

// The reads. There is no other, and none changes anything.
const (
	AWSCallerIdentity AWSRead = iota + 1
	AWSAccountSummary
	AWSRegions
	AWSVpcs
	AWSSecurityGroups
	AWSInstances
	AWSNetworkInterfaces
	AWSTrails
	AWSTrailStatus
	AWSS3Buckets
	AWSS3PublicAccessBlock
	AWSS3PolicyStatus
	AWSS3Encryption
	AWSS3Versioning
	AWSS3Logging
	AWSS3Ownership
	AWSS3ACL
	AWSS3AccountBlock
	AWSS3Policy
	AWSAuthorizationDetails
	AWSPasswordPolicy
	AWSLoginProfile
	AWSMFADevices
	AWSAccessKeys
)

// Limits of one account connection.
const (
	MaxAWSResponse = 8 << 20
	maxAWSBytes    = 64 << 20
	maxAWSRequests = 1000
	maxAWSToken    = 4096
	awsInterval    = 100 * time.Millisecond
)

// Read errors. None carries remote text. ErrAWS stops the collection; after the
// other two the rest may still be read.
var (
	ErrAWS              = errors.New("aws read refused")
	ErrAWSDenied        = errors.New("aws denied the read")
	ErrAWSUnavailable   = errors.New("aws read failed")
	ErrAWSNotConfigured = errors.New("aws configuration is absent")
)

const trailTarget = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."

type awsOperation struct {
	name, service, version string // version is empty for the JSON protocol
	paged                  bool
}

var awsReads = map[AWSRead]awsOperation{
	AWSCallerIdentity:       {"GetCallerIdentity", "sts", "2011-06-15", false},
	AWSAccountSummary:       {"GetAccountSummary", "iam", "2010-05-08", false},
	AWSRegions:              {"DescribeRegions", "ec2", "2016-11-15", false},
	AWSVpcs:                 {"DescribeVpcs", "ec2", "2016-11-15", true},
	AWSSecurityGroups:       {"DescribeSecurityGroups", "ec2", "2016-11-15", true},
	AWSInstances:            {"DescribeInstances", "ec2", "2016-11-15", true},
	AWSNetworkInterfaces:    {"DescribeNetworkInterfaces", "ec2", "2016-11-15", true},
	AWSTrails:               {"DescribeTrails", "cloudtrail", "", false},
	AWSTrailStatus:          {"GetTrailStatus", "cloudtrail", "", false},
	AWSS3Buckets:            {"ListBuckets", "s3", "", true},
	AWSS3PublicAccessBlock:  {"GetBucketPublicAccessBlock", "s3", "", false},
	AWSS3PolicyStatus:       {"GetBucketPolicyStatus", "s3", "", false},
	AWSS3Encryption:         {"GetBucketEncryption", "s3", "", false},
	AWSS3Versioning:         {"GetBucketVersioning", "s3", "", false},
	AWSS3Logging:            {"GetBucketLogging", "s3", "", false},
	AWSS3Ownership:          {"GetBucketOwnershipControls", "s3", "", false},
	AWSS3Policy:             {"GetBucketPolicy", "s3", "", false},
	AWSS3AccountBlock:       {"GetAccountPublicAccessBlock", "s3-control", "", false},
	AWSS3ACL:                {"GetBucketAcl", "s3", "", false},
	AWSAuthorizationDetails: {"GetAccountAuthorizationDetails", "iam", "2010-05-08", true},
	AWSPasswordPolicy:       {"GetAccountPasswordPolicy", "iam", "2010-05-08", false},
	AWSLoginProfile:         {"GetLoginProfile", "iam", "2010-05-08", false},
	AWSMFADevices:           {"ListMFADevices", "iam", "2010-05-08", false},
	AWSAccessKeys:           {"ListAccessKeys", "iam", "2010-05-08", false},
}

var iamUserName = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ValidAWSBucket accepts general-purpose bucket names only.
func ValidAWSBucket(name string) bool {
	if !bucketName.MatchString(name) || strings.Contains(name, "..") || strings.Contains(name, ".-") ||
		strings.Contains(name, "-.") || strings.HasPrefix(name, "xn--") ||
		strings.HasPrefix(name, "sthree-") || strings.HasPrefix(name, "amzn-s3-demo-") ||
		strings.HasSuffix(name, "-s3alias") || strings.HasSuffix(name, "--x-s3") ||
		strings.HasSuffix(name, "--ol-s3") || strings.HasSuffix(name, ".mrap") ||
		strings.HasSuffix(name, "--table-s3") || strings.HasSuffix(name, "--vector-s3") {
		return false
	}
	_, err := netip.ParseAddr(name)
	return err != nil
}

var trailARN = regexp.MustCompile(`^arn:aws:cloudtrail:[a-z0-9-]{1,32}:([0-9]{12}):trail/[A-Za-z0-9._-]{1,128}$`)

// awsDialAddr is replaced only by this package's tests.
var awsDialAddr = func(a netip.Addr, port uint16) string { return netip.AddrPortFrom(a, port).String() }

// AWS is the pinned connection of one run's one account.
type AWS struct {
	g *Guard
	b clusterbind.AWSBinding
	h *handle // names the DNS queries in the ledger

	mu       sync.Mutex // one read at a time
	requests int
	bytes    int
	last     time.Time
}

// OpenAWS returns the connection the run's grant pins for account.
func (g *Guard) OpenAWS(account string) (*AWS, error) {
	if g.healthy() != nil || g.run.Activity() != "cloud" || !slices.Equal(g.run.Accounts(), []string{account}) {
		return nil, ErrAWS
	}
	b, ok := g.run.AWSBinding()
	if !ok || b.Account != account || g.run.Settings().Assessment.OperationTimeout <= 0 {
		return nil, ErrAWS
	}
	// Resolution is made under a handle of its own that ends with the guard.
	ctx, cancel := context.WithCancel(g.ctx)
	h := &handle{check: "aws.collection", asset: account, deadline: time.Now().Add(g.run.Settings().Assessment.RunTimeout),
		ctx: ctx, cancel: cancel, guard: g, done: map[string]string{}}
	g.mu.Lock()
	g.handles[h] = true
	g.mu.Unlock()
	return &AWS{g: g, b: b, h: h}, nil
}

// Identity is what the grant binds: the account and the caller's ARN.
func (a *AWS) Identity() (account, arn string) { return a.b.Account, a.b.CallerARN }

// Regions are the approved regions.
func (a *AWS) Regions() []string { return slices.Clone(a.b.Regions) }

// Close ends the connection's authority to resolve names.
func (a *AWS) Close() { a.g.Release(Handle{a.h}) }

// Reject records that a completed read did not show what the grant binds.
func (a *AWS) Reject(read AWSRead) error {
	op, ok := awsReads[read]
	if !ok {
		return ErrAWS
	}
	return a.g.recordAWS(a.b.Account, op.name, "failed", "")
}

// endpoint is derived from the service and region alone. IAM is global.
func (op awsOperation) endpoint(region string) (host, signingRegion string) {
	if op.service == "iam" {
		return "iam.amazonaws.com", "us-east-1"
	}
	return op.service + "." + region + ".amazonaws.com", region
}

// Read performs one read in an approved region and returns the response body.
// arg is a list's page token, the trail of GetTrailStatus, or empty. The intent
// is on record before anything leaves and the outcome before the body is
// returned. Nothing is retried.
func (a *AWS) Read(ctx context.Context, read AWSRead, region, arg string) ([]byte, error) {
	if !a.b.ExpiresAt.IsZero() && !time.Now().Before(a.b.ExpiresAt) {
		return nil, ErrAWS
	}
	op, ok := awsReads[read]
	if !ok || !slices.Contains(a.b.Regions, region) || len(arg) > maxAWSToken {
		return nil, ErrAWS
	}
	userRead := read == AWSLoginProfile || read == AWSMFADevices || read == AWSAccessKeys
	if userRead && !iamUserName.MatchString(arg) {
		return nil, ErrAWS
	}
	if read == AWSS3AccountBlock && arg != "" {
		return nil, ErrAWS
	}
	if op.service == "s3" && read != AWSS3Buckets {
		if !ValidAWSBucket(arg) {
			return nil, ErrAWS
		}
	} else if read == AWSTrailStatus {
		if m := trailARN.FindStringSubmatch(arg); m == nil || m[1] != a.b.Account {
			return nil, ErrAWS
		}
	} else if arg != "" && !op.paged && !userRead {
		return nil, ErrAWS
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var cancel context.CancelFunc
	if a.b.ExpiresAt.IsZero() {
		ctx, cancel = context.WithCancel(ctx)
	} else {
		ctx, cancel = context.WithDeadline(ctx, a.b.ExpiresAt)
	}
	defer cancel()
	defer context.AfterFunc(a.g.ctx, cancel)()
	select {
	case <-time.After(time.Until(a.last.Add(awsInterval))):
	case <-ctx.Done():
		return nil, ErrAWS
	}
	a.last = time.Now()
	if a.g.healthy() != nil || ctx.Err() != nil || a.requests >= maxAWSRequests || a.bytes > maxAWSBytes {
		return nil, ErrAWS
	}
	a.requests++
	operation := op.name + " " + region
	if a.g.recordAWS(a.b.Account, operation, "allowed", "") != nil {
		return nil, ErrAWS
	}
	raw, err := a.send(ctx, op, region, arg)
	if a.g.healthy() != nil || ctx.Err() != nil {
		err = ErrAWS
	}
	if err != nil {
		decision := "failed"
		if errors.Is(err, ErrAWSDenied) {
			decision = "denied"
		}
		if a.g.recordAWS(a.b.Account, operation, decision, "") != nil {
			return nil, ErrAWS
		}
		return nil, err
	}
	if a.g.recordAWS(a.b.Account, operation, "completed", hashHex(raw)) != nil {
		return nil, ErrAWS
	}
	return raw, nil
}

func (a *AWS) send(ctx context.Context, op awsOperation, region, arg string) ([]byte, error) {
	host, signingRegion := op.endpoint(region)
	if op.service == "s3-control" {
		host = a.b.Account + "." + host
	}
	timeout := a.g.run.Settings().Assessment.OperationTimeout
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var body []byte
	if op.service == "s3" || op.service == "s3-control" {
		// S3 uses a signed GET with a bounded, fixed query below.
	} else if op.version != "" {
		form := url.Values{"Action": {op.name}, "Version": {op.version}}
		if op.name == "GetLoginProfile" || op.name == "ListMFADevices" || op.name == "ListAccessKeys" {
			form.Set("UserName", arg)
			if op.name != "GetLoginProfile" {
				form.Set("MaxItems", "1000")
			}
		}
		if op.paged {
			if op.service == "iam" {
				form.Set("MaxItems", "1000")
				if arg != "" {
					form.Set("Marker", arg)
				}
			} else {
				form.Set("MaxResults", "1000")
				if arg != "" {
					form.Set("NextToken", arg)
				}
			}
		}
		body = []byte(form.Encode())
	} else {
		input := map[string]string{}
		if arg != "" {
			input["Name"] = arg
		}
		body, _ = json.Marshal(input)
	}

	// The run's own resolver, and one forbidden address blocks the name.
	var addrs []netip.Addr
	for _, typ := range []string{"A", "AAAA"} {
		answer, err := a.g.lookup(ctx, a.h, host, typ)
		if err != nil {
			return nil, ErrAWSUnavailable
		}
		for _, r := range answer.Records {
			addr, err := netip.ParseAddr(r.Value)
			if err != nil {
				return nil, ErrAWSUnavailable
			}
			addrs = append(addrs, addr.Unmap())
		}
	}
	if len(addrs) == 0 || !a.g.permit(addrs) {
		return nil, ErrAWSUnavailable
	}

	port := a.g.port
	authority := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: false,
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig: &tls.Config{RootCAs: a.g.roots, ServerName: host, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != authority || a.g.healthy() != nil {
				return nil, ErrAWS
			}
			return dialer.DialContext(ctx, "tcp", awsDialAddr(addrs[0], port))
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	method, target := http.MethodPost, "https://"+authority+"/"
	if op.service == "s3-control" {
		method = http.MethodGet
		target = "https://" + authority + "/v20180820/configuration/publicAccessBlock"
	}
	if op.service == "s3" {
		method = http.MethodGet
		u := url.URL{Scheme: "https", Host: authority, Path: "/"}
		q := url.Values{}
		switch op.name {
		case "ListBuckets":
			q.Set("max-buckets", "1000")
			q.Set("bucket-region", region)
			if arg != "" {
				q.Set("continuation-token", arg)
			}
		case "GetBucketPublicAccessBlock":
			u.Path = "/" + arg
			q.Set("publicAccessBlock", "")
		case "GetBucketPolicyStatus":
			u.Path = "/" + arg
			q.Set("policyStatus", "")
		case "GetBucketEncryption", "GetBucketVersioning", "GetBucketLogging", "GetBucketOwnershipControls", "GetBucketAcl", "GetBucketPolicy":
			u.Path = "/" + arg
			subresource := map[string]string{"GetBucketEncryption": "encryption", "GetBucketVersioning": "versioning", "GetBucketLogging": "logging", "GetBucketOwnershipControls": "ownershipControls", "GetBucketAcl": "acl", "GetBucketPolicy": "policy"}
			q.Set(subresource[op.name], "")
		default:
			return nil, ErrAWS
		}
		u.RawQuery = q.Encode()
		target = u.String()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(string(body)))
	if err != nil {
		return nil, ErrAWSUnavailable
	}
	if op.service == "s3-control" {
		req.Header.Set("X-Amz-Account-Id", a.b.Account)
		req.Header.Set("X-Amz-Content-Sha256", hashHex(body))
	} else if op.service == "s3" {
		req.Header.Set("X-Amz-Content-Sha256", hashHex(body))
		if op.name != "ListBuckets" {
			req.Header.Set("X-Amz-Expected-Bucket-Owner", a.b.Account)
		}
	} else if op.version != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	} else {
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", trailTarget+op.name)
	}
	// The dial re-checks health; this is the last check before the keys are used.
	if a.g.healthy() != nil {
		return nil, ErrAWS
	}
	if !a.b.ExpiresAt.IsZero() && !time.Now().Before(a.b.ExpiresAt) {
		return nil, ErrAWS
	}
	signingService := op.service
	if signingService == "s3-control" {
		signingService = "s3"
	}
	if err := signAWS(req, body, a.b.AccessKeyID, a.b.SecretAccessKey, a.b.SessionToken, signingRegion, signingService, time.Now()); err != nil {
		return nil, ErrAWS
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrAWSUnavailable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxAWSResponse+1))
	a.bytes += len(raw)
	switch {
	case err != nil || len(raw) > MaxAWSResponse || a.bytes > maxAWSBytes:
		return nil, ErrAWSUnavailable
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return nil, ErrAWSDenied
	case resp.StatusCode == http.StatusNotFound && op.service == "iam" && (op.name == "GetLoginProfile" || op.name == "GetAccountPasswordPolicy"):
		var doc struct {
			Code string `xml:"Error>Code"`
		}
		if xml.Unmarshal(raw, &doc) == nil && doc.Code == "NoSuchEntity" {
			return nil, ErrAWSNotConfigured
		}
		return nil, ErrAWSUnavailable
	case resp.StatusCode == http.StatusNotFound && (op.service == "s3" || op.service == "s3-control"):
		var doc struct {
			Code string `xml:"Code"`
		}
		if xml.Unmarshal(raw, &doc) == nil &&
			(op.name == "GetAccountPublicAccessBlock" && doc.Code == "NoSuchPublicAccessBlockConfiguration" ||
				op.name == "GetBucketPublicAccessBlock" && doc.Code == "NoSuchPublicAccessBlockConfiguration" ||
				(op.name == "GetBucketPolicyStatus" || op.name == "GetBucketPolicy") && doc.Code == "NoSuchBucketPolicy" ||
				op.name == "GetBucketEncryption" && doc.Code == "ServerSideEncryptionConfigurationNotFoundError" ||
				op.name == "GetBucketOwnershipControls" && doc.Code == "OwnershipControlsNotFoundError") {
			return nil, ErrAWSNotConfigured
		}
		return nil, ErrAWSUnavailable
	case resp.StatusCode != http.StatusOK:
		return nil, ErrAWSUnavailable
	}
	return raw, nil
}

// recordAWS carries no credential and no response content, only its digest.
func (g *Guard) recordAWS(account, operation, decision, response string) error {
	data := map[string]string{"asset": account, "operation": "aws:" + operation, "decision": decision,
		"connection_sha256": g.run.Digests()["connection"]}
	if response != "" {
		data["response_sha256"] = response
	}
	return g.record("authorization", data)
}
