package netguard

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/store"
)

type awsFixture struct {
	g   *Guard
	fs  *fakeStore
	dir string
	mu  sync.Mutex
	got []string // "host action body"
}

func (f *awsFixture) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.got...)
}

// newAWSFixture grants a run one account, with every AWS host resolved by a
// fixture resolver to a TLS server on loopback.
func newAWSFixture(t *testing.T, handler http.HandlerFunc) *awsFixture {
	t.Helper()
	requireIsolatedFixture(t)
	f := &awsFixture{}
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	hosts := []string{"sts.ap-south-1.amazonaws.com", "iam.amazonaws.com", "ec2.ap-south-1.amazonaws.com", "cloudtrail.ap-south-1.amazonaws.com",
		"s3.ap-south-1.amazonaws.com", "123456789012.s3-control.ap-south-1.amazonaws.com"}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aws fixture"},
		DNSNames: hosts, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	check(err)
	leaf, err := x509.ParseCertificate(der)
	check(err)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		host, _, _ := net.SplitHostPort(r.Host)
		f.mu.Lock()
		f.got = append(f.got, host+" "+r.Header.Get("X-Amz-Target")+" "+string(body))
		f.mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEEXAMPLE00/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handler(w, r)
	})}
	go func() {
		_ = server.Serve(tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}))
	}()
	t.Cleanup(func() { _ = server.Close() })

	records := map[string][]string{}
	for _, h := range hosts {
		records[h+". A"] = []string{h + ". 60 IN A 93.184.216.34"}
	}
	dnsServer := newServer(t)
	dnsServer.set(zone(records))

	f.dir, err = filepath.EvalSymlinks(t.TempDir())
	check(err)
	check(os.Chmod(f.dir, 0o700))
	write := func(name, body string) string {
		check(os.WriteFile(filepath.Join(f.dir, name), []byte(body), 0o600))
		return clusterDigest([]byte(body))
	}
	binding, err := json.Marshal(map[string]any{"version": 1, "account": "123456789012",
		"caller_arn": "arn:aws:sts::123456789012:assumed-role/audit/me", "regions": []string{"ap-south-1"},
		"access_key_id": "AKIAEXAMPLEEXAMPLE00", "secret_file": "secret", "secret_sha256": write("secret", "very-secret-key")})
	check(err)
	stamp := "2006-01-02T15:04:05Z"
	write("grants.yaml", fmt.Sprintf(`version: 1
grants:
  - id: G1
    activity: cloud
    network: provider
    assets: ["123456789012"]
    activities: [aws-readonly-audit]
    not_before: "%s"
    not_after: "%s"
    approved_by: sec
    reference: CHG-1
    document: approval.txt
    document_sha256: %s
    connection_sha256: %s
    connection_isolation: application_only
`, now.Add(-time.Minute).Format(stamp), now.Add(time.Hour).Format(stamp),
		write("approval.txt", "approved"), write("binding.json", string(binding))))
	write("c.yaml", `version: 1
project: {name: p, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam, aws-vpc, aws-cloudtrail]}
infra: {aws_connection_file: binding.json}
authorization: {grants_file: grants.yaml, grant_id: G1}
dns: {resolver: "`+dnsServer.addr+`"}
`)
	f.g, f.fs, _, _ = newGuardAt(t, filepath.Join(f.dir, "c.yaml"))
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	f.g.roots = roots
	f.g.port = l.Addr().(*net.TCPAddr).AddrPort().Port()
	// The fixture answers with a public address; the connection is redirected to
	// loopback by the test hook below.
	f.g.permit = func(a []netip.Addr) bool { return len(a) == 1 && a[0] == netip.MustParseAddr("93.184.216.34") }
	old := awsDialAddr
	awsDialAddr = func(a netip.Addr, port uint16) string { return "127.0.0.1:" + strconv.Itoa(int(port)) }
	t.Cleanup(func() { awsDialAddr = old })
	return f
}

func (f *awsFixture) open(t *testing.T) *AWS {
	t.Helper()
	a, err := f.g.OpenAWS("123456789012")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func ok200(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<R/>") }

func TestAWSReadsAreFixedSignedAndRecorded(t *testing.T) {
	f := newAWSFixture(t, ok200)
	a := f.open(t)
	if account, arn := a.Identity(); account != "123456789012" || arn != "arn:aws:sts::123456789012:assumed-role/audit/me" {
		t.Fatal(account, arn)
	}
	for _, c := range []struct {
		read AWSRead
		arg  string
	}{{AWSCallerIdentity, ""}, {AWSAccountSummary, ""}, {AWSSecurityGroups, "tok&Action=DeleteUser"}, {AWSTrails, ""},
		{AWSTrailStatus, "arn:aws:cloudtrail:ap-south-1:123456789012:trail/main"}} {
		if _, err := a.Read(context.Background(), c.read, "ap-south-1", c.arg); err != nil {
			t.Fatal(c.read, err)
		}
	}
	target := "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
	want := []string{
		"sts.ap-south-1.amazonaws.com  Action=GetCallerIdentity&Version=2011-06-15",
		"iam.amazonaws.com  Action=GetAccountSummary&Version=2010-05-08",
		"ec2.ap-south-1.amazonaws.com  Action=DescribeSecurityGroups&MaxResults=1000&NextToken=tok%26Action%3DDeleteUser&Version=2016-11-15",
		"cloudtrail.ap-south-1.amazonaws.com " + target + "DescribeTrails {}",
		"cloudtrail.ap-south-1.amazonaws.com " + target + `GetTrailStatus {"Name":"arn:aws:cloudtrail:ap-south-1:123456789012:trail/main"}`,
	}
	if got := strings.Join(f.requests(), "\n"); got != strings.Join(want, "\n") {
		t.Errorf("sent:\n%s", got)
	}
	log := fmt.Sprint(f.fs.logged)
	if strings.Count(log, "response_sha256") != 5 || strings.Contains(log, "very-secret-key") {
		t.Error(log)
	}
}

func TestAWSRefusesAnythingElse(t *testing.T) {
	f := newAWSFixture(t, ok200)
	if _, err := f.g.OpenAWS("999999999999"); !errors.Is(err, ErrAWS) {
		t.Error("another account:", err)
	}
	a := f.open(t)
	for name, c := range map[string]struct {
		read        AWSRead
		region, arg string
	}{
		"unknown read":         {99, "ap-south-1", ""},
		"unapproved region":    {AWSInstances, "us-east-1", ""},
		"token on identity":    {AWSCallerIdentity, "ap-south-1", "x"},
		"oversized token":      {AWSInstances, "ap-south-1", strings.Repeat("a", 5000)},
		"foreign trail":        {AWSTrailStatus, "ap-south-1", "arn:aws:cloudtrail:ap-south-1:999999999999:trail/x"},
		"not a trail":          {AWSTrailStatus, "ap-south-1", "arn:aws:iam::123456789012:user/x"},
		"status without trail": {AWSTrailStatus, "ap-south-1", ""},
	} {
		if _, err := a.Read(context.Background(), c.read, c.region, c.arg); !errors.Is(err, ErrAWS) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := f.requests(); len(got) != 0 {
		t.Error("sent:", got)
	}
}

func TestAWSIAMReadsAreBoundAndEncoded(t *testing.T) {
	f := newAWSFixture(t, ok200)
	a := f.open(t)
	for _, tc := range []struct {
		read AWSRead
		arg  string
	}{
		{AWSAuthorizationDetails, "page+token"},
		{AWSPasswordPolicy, ""},
		{AWSLoginProfile, "alice"},
		{AWSMFADevices, "alice"},
		{AWSAccessKeys, "alice"},
	} {
		if _, err := a.Read(context.Background(), tc.read, "ap-south-1", tc.arg); err != nil {
			t.Fatal(tc.read, err)
		}
	}
	got := strings.Join(f.requests(), "\n")
	for _, want := range []string{
		"Action=GetAccountAuthorizationDetails&Marker=page%2Btoken&MaxItems=1000&Version=2010-05-08",
		"Action=GetAccountPasswordPolicy&Version=2010-05-08",
		"Action=GetLoginProfile&UserName=alice&Version=2010-05-08",
		"Action=ListMFADevices&MaxItems=1000&UserName=alice&Version=2010-05-08",
		"Action=ListAccessKeys&MaxItems=1000&UserName=alice&Version=2010-05-08",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	for _, name := range []string{"", "alice&Action=DeleteUser", "arn:aws:iam::123456789012:user/alice"} {
		if _, err := a.Read(context.Background(), AWSAccessKeys, "ap-south-1", name); !errors.Is(err, ErrAWS) {
			t.Errorf("accepted invalid user %q: %v", name, err)
		}
	}
}

func TestAWSTellsDenialFromFailureFromStop(t *testing.T) {
	status := http.StatusForbidden
	f := newAWSFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		if status == http.StatusFound {
			w.Header().Set("Location", "https://evil.example/")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, "<Error>do not repeat this</Error>")
	})
	a := f.open(t)
	read := func() error {
		raw, err := a.Read(context.Background(), AWSInstances, "ap-south-1", "")
		if raw != nil || strings.Contains(fmt.Sprint(err), "do not repeat") {
			t.Error("remote content passed on", string(raw), err)
		}
		return err
	}
	if err := read(); !errors.Is(err, ErrAWSDenied) {
		t.Error("403:", err)
	}
	for _, status = range []int{http.StatusFound, http.StatusInternalServerError, http.StatusBadRequest} {
		if err := read(); !errors.Is(err, ErrAWSUnavailable) {
			t.Error(status, err)
		}
	}
	if n := len(f.requests()); n != 4 {
		t.Errorf("%d requests: no retry, no redirect", n)
	}
	f.fs.mu.Lock()
	f.fs.full = store.ErrWrite
	f.fs.mu.Unlock()
	if err := read(); !errors.Is(err, ErrAWS) || len(f.requests()) != 4 {
		t.Error("unwritten intent:", err)
	}
}

func TestAWSStopsWhenTheCredentialChanges(t *testing.T) {
	f := newAWSFixture(t, ok200)
	a := f.open(t)
	if err := os.WriteFile(filepath.Join(f.dir, "secret"), []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = f.g.run.Check()
	if _, err := a.Read(context.Background(), AWSInstances, "ap-south-1", ""); !errors.Is(err, ErrAWS) || len(f.requests()) != 0 {
		t.Fatal(err, f.requests())
	}
}

// A name that resolves anywhere but to a permitted address gets no connection
// and no credential.
func TestAWSRefusesAForbiddenAddress(t *testing.T) {
	requireIsolatedFixture(t)
	f := newAWSFixture(t, ok200)
	f.g.permit = f.g.run.ScopePermitsAll // the production policy
	a := f.open(t)
	f.g.permit = func([]netip.Addr) bool { return false }
	if _, err := a.Read(context.Background(), AWSInstances, "ap-south-1", ""); !errors.Is(err, ErrAWSUnavailable) || len(f.requests()) != 0 {
		t.Fatal(err, f.requests())
	}
}
