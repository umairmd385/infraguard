package netguard

// The one AWS account a grant pins (ADR-0021). The guard holds the keys, derives
// every host name itself and writes every request: a caller chooses one of the
// reads below, an approved region and, where the read takes one, the service's
// own page token or a trail of the bound account.

import (
	"context"
	"crypto/tls"
	"encoding/json"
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
	ErrAWS            = errors.New("aws read refused")
	ErrAWSDenied      = errors.New("aws denied the read")
	ErrAWSUnavailable = errors.New("aws read failed")
)

const trailTarget = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."

type awsOperation struct {
	name, service, version string // version is empty for the JSON protocol
	paged                  bool
}

var awsReads = map[AWSRead]awsOperation{
	AWSCallerIdentity:    {"GetCallerIdentity", "sts", "2011-06-15", false},
	AWSAccountSummary:    {"GetAccountSummary", "iam", "2010-05-08", false},
	AWSRegions:           {"DescribeRegions", "ec2", "2016-11-15", false},
	AWSVpcs:              {"DescribeVpcs", "ec2", "2016-11-15", true},
	AWSSecurityGroups:    {"DescribeSecurityGroups", "ec2", "2016-11-15", true},
	AWSInstances:         {"DescribeInstances", "ec2", "2016-11-15", true},
	AWSNetworkInterfaces: {"DescribeNetworkInterfaces", "ec2", "2016-11-15", true},
	AWSTrails:            {"DescribeTrails", "cloudtrail", "", false},
	AWSTrailStatus:       {"GetTrailStatus", "cloudtrail", "", false},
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
	op, ok := awsReads[read]
	if !ok || !slices.Contains(a.b.Regions, region) || len(arg) > maxAWSToken {
		return nil, ErrAWS
	}
	if read == AWSTrailStatus {
		if m := trailARN.FindStringSubmatch(arg); m == nil || m[1] != a.b.Account {
			return nil, ErrAWS
		}
	} else if arg != "" && !op.paged {
		return nil, ErrAWS
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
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
	timeout := a.g.run.Settings().Assessment.OperationTimeout
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var body []byte
	if op.version != "" {
		form := url.Values{"Action": {op.name}, "Version": {op.version}}
		if op.paged {
			form.Set("MaxResults", "1000")
			if arg != "" {
				form.Set("NextToken", arg)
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+authority+"/", strings.NewReader(string(body)))
	if err != nil {
		return nil, ErrAWSUnavailable
	}
	if op.version != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	} else {
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", trailTarget+op.name)
	}
	// The dial re-checks health; this is the last check before the keys are used.
	if a.g.healthy() != nil {
		return nil, ErrAWS
	}
	signAWS(req, body, a.b.AccessKeyID, a.b.SecretAccessKey, a.b.SessionToken, signingRegion, op.service, time.Now())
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
