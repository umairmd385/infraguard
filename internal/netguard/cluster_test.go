package netguard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type clusterFixture struct {
	g        *Guard
	fs       *fakeStore
	dir      string
	requests atomic.Int64
}

func clusterDigest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// newClusterFixture grants a run one cluster served over TLS on loopback.
// endpoint replaces the server's address in the binding when not empty.
func newClusterFixture(t *testing.T, endpoint string, lifetime time.Duration, handler http.HandlerFunc) *clusterFixture {
	t.Helper()
	f := &clusterFixture{}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster.example"},
		DNSNames: []string{"cluster.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		handler(w, r)
	})}
	go func() {
		_ = server.Serve(tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}))
	}()
	t.Cleanup(func() { _ = server.Close() })
	if endpoint == "" {
		endpoint = l.Addr().String()
	}
	if f.dir, err = filepath.EvalSymlinks(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		if err := os.WriteFile(filepath.Join(f.dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return clusterDigest([]byte(body))
	}
	if err := os.Chmod(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	binding, err := json.Marshal(map[string]any{"version": 1, "endpoint": endpoint, "server_name": "cluster.example",
		"ca_pem":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"cluster_uid": "cluster-uid", "username": "auditor", "token_file": "token",
		"token_sha256": write("token", "secret-token")})
	if err != nil {
		t.Fatal(err)
	}
	stamp := "2006-01-02T15:04:05Z"
	write("grants.yaml", fmt.Sprintf(`version: 1
grants:
  - id: G1
    activity: kubernetes
    network: cluster
    assets: [prod]
    activities: [k8s-readonly-audit]
    not_before: "%s"
    not_after: "%s"
    approved_by: sec
    reference: CHG-1
    document: approval.txt
    document_sha256: %s
    connection_sha256: %s
    connection_isolation: application_only
`, now.Add(-time.Minute).Format(stamp), now.Add(lifetime).Format(stamp),
		write("approval.txt", "approved"), write("binding.json", string(binding))))
	write("c.yaml", `version: 1
project: {name: p, environment: production}
scope: {clusters: [prod]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads]}
infra: {kubernetes_connection_file: binding.json}
authorization: {grants_file: grants.yaml, grant_id: G1}
`)
	f.g, f.fs, _, _ = newGuardAt(t, filepath.Join(f.dir, "c.yaml"))
	return f
}

func (f *clusterFixture) open(t *testing.T) *Cluster {
	t.Helper()
	c, err := f.g.OpenCluster("prod")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func answerAll(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"items":[]}`) }

func TestClusterReadsAreFixedAndRecorded(t *testing.T) {
	var got []string
	f := newClusterFixture(t, "", time.Hour, func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		answerAll(w, r)
	})
	c := f.open(t)
	for _, read := range []struct {
		what ClusterRead
		next string
	}{{ClusterWhoAmI, ""}, {ClusterSystemNamespace, ""}, {ClusterNamespaces, ""}, {ClusterPods, "a b&watch=true"}} {
		if _, err := c.Read(context.Background(), read.what, read.next); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"POST /apis/authentication.k8s.io/v1/selfsubjectreviews Bearer secret-token",
		"GET /api/v1/namespaces/kube-system Bearer secret-token",
		"GET /api/v1/namespaces?limit=500 Bearer secret-token",
		"GET /api/v1/pods?continue=a+b%26watch%3Dtrue&limit=500 Bearer secret-token",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s", strings.Join(got, "\n"))
	}
	completed := 0
	for _, record := range f.fs.logged {
		if strings.Contains(fmt.Sprint(record), "secret-token") {
			t.Fatal("token in the ledger")
		}
		if record["decision"] == "completed" {
			completed++
			if record["response_sha256"] != clusterDigest([]byte(`{"items":[]}`)) {
				t.Fatalf("record %v", record)
			}
		}
	}
	if completed != 4 {
		t.Fatalf("%d completed reads on record", completed)
	}
}

func TestRejectUnapprovedOperations(t *testing.T) {
	f := newClusterFixture(t, "", time.Hour, answerAll)
	c := f.open(t)
	for _, x := range []struct {
		what ClusterRead
		next string
	}{{0, ""}, {999, ""}, {ClusterWhoAmI, "x"}, {ClusterSystemNamespace, "x"}, {ClusterPods, strings.Repeat("x", maxContinue+1)}} {
		if _, err := c.Read(context.Background(), x.what, x.next); !errors.Is(err, ErrCluster) {
			t.Errorf("read %d %.8q: %v", x.what, x.next, err)
		}
	}
	if _, err := f.g.OpenCluster("other"); err == nil {
		t.Error("opened a cluster outside the scope")
	}
	if n := f.requests.Load(); n != 0 {
		t.Fatalf("%d requests", n)
	}
}

func TestPinnedDial(t *testing.T) {
	f := newClusterFixture(t, "", time.Hour, answerAll)
	c := f.open(t)
	for _, to := range [][2]string{{"tcp", "other.example:443"}, {"udp", c.authority}, {"tcp", "127.0.0.1:1"}} {
		if conn, err := c.transport.DialContext(context.Background(), to[0], to[1]); err == nil {
			_ = conn.Close()
			t.Errorf("dialled %v", to)
		}
	}
}

func TestClusterNeverDialsMetadataOrLinkLocal(t *testing.T) {
	for _, endpoint := range []string{"169.254.169.254:80", "169.254.10.1:443", "[fe80::1]:443", "[64:ff9b::a9fe:a9fe]:443"} {
		t.Run(endpoint, func(t *testing.T) {
			f := newClusterFixture(t, endpoint, time.Hour, answerAll)
			if _, err := f.g.OpenCluster("prod"); !errors.Is(err, ErrCluster) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestClusterRefusesBadResponses(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://192.0.2.1/", http.StatusFound)
		},
		"forbidden": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"oversized": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, MaxClusterResponse+1)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newClusterFixture(t, "", time.Hour, handler)
			if _, err := f.open(t).Read(context.Background(), ClusterPods, ""); !errors.Is(err, ErrCluster) {
				t.Fatalf("err=%v", err)
			}
			if last := f.fs.logged[len(f.fs.logged)-1]; last["decision"] != "failed" || f.requests.Load() != 1 {
				t.Fatalf("%v after %d requests", last, f.requests.Load())
			}
		})
	}
}

// Each cluster record in turn cannot be written: nothing further is sent.
func TestClusterStopsAtTheFirstUnwrittenRecord(t *testing.T) {
	reads := []ClusterRead{ClusterWhoAmI, ClusterSystemNamespace, ClusterNamespaces, ClusterPods}
	for failAt := 1; failAt <= 2*len(reads); failAt++ {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			f := newClusterFixture(t, "", time.Hour, answerAll)
			c := f.open(t)
			n := 0
			f.fs.failOn = func(_ string, data map[string]string) error {
				if data["decision"] == "" {
					return nil
				}
				if n++; n == failAt {
					return errors.New("disk full")
				}
				return nil
			}
			succeeded := 0
			for _, read := range reads {
				if _, err := c.Read(context.Background(), read, ""); err == nil {
					succeeded++
				}
			}
			// Records alternate: intent (odd), outcome (even).
			if want := int64(failAt / 2); f.requests.Load() != want || succeeded != (failAt-1)/2 {
				t.Fatalf("%d requests, %d successes", f.requests.Load(), succeeded)
			}
		})
	}
}

func TestClusterStopsWhenTheCredentialChanges(t *testing.T) {
	f := newClusterFixture(t, "", time.Hour, answerAll)
	c := f.open(t)
	if err := os.WriteFile(filepath.Join(f.dir, "token"), []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = f.g.run.Check()
	if _, err := c.Read(context.Background(), ClusterPods, ""); !errors.Is(err, ErrCluster) || f.requests.Load() != 0 {
		t.Fatalf("err=%v requests=%d", err, f.requests.Load())
	}
}

// A request in flight ends with its caller, the guard or the authorization.
func TestClusterReadInFlightEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		lifetime time.Duration
		end      func(*clusterFixture, context.CancelFunc)
	}{
		"caller cancels": {time.Hour, func(_ *clusterFixture, cancel context.CancelFunc) { cancel() }},
		"guard closes":   {time.Hour, func(f *clusterFixture, _ context.CancelFunc) { f.g.Close() }},
		"grant expires":  {3 * time.Second, func(*clusterFixture, context.CancelFunc) {}},
		"token changes": {time.Hour, func(f *clusterFixture, _ context.CancelFunc) {
			_ = os.WriteFile(filepath.Join(f.dir, "token"), []byte("rotated"), 0o600)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			arrived, release := make(chan struct{}), make(chan struct{})
			f := newClusterFixture(t, "", tc.lifetime, func(http.ResponseWriter, *http.Request) {
				close(arrived)
				<-release
			})
			t.Cleanup(func() { close(release) })
			c := f.open(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := c.Read(ctx, ClusterPods, ""); done <- err }()
			<-arrived
			start := time.Now()
			tc.end(f, cancel)
			select {
			case err := <-done:
				if !errors.Is(err, ErrCluster) {
					t.Fatalf("err=%v", err)
				}
				t.Logf("ended after %s", time.Since(start))
			case <-time.After(8 * time.Second):
				t.Fatal("still in flight")
			}
		})
	}
}
