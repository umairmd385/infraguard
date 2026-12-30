//go:build linux

package kubecollect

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

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

type granted struct {
	guard    *netguard.Guard
	requests atomic.Int64
	port     int
	reports  string
}

// newGranted builds a real run, ledger included, for a cluster on loopback.
func newGranted(t *testing.T) *granted {
	t.Helper()
	f := &granted{}
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster.example"},
		DNSNames: []string{"cluster.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	check(err)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	f.port = l.Addr().(*net.TCPAddr).Port
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		what := map[string]netguard.ClusterRead{
			"/apis/authentication.k8s.io/v1/selfsubjectreviews": netguard.ClusterWhoAmI,
			"/api/v1/namespaces/kube-system":                    netguard.ClusterSystemNamespace,
			"/api/v1/namespaces":                                netguard.ClusterNamespaces,
			"/api/v1/pods":                                      netguard.ClusterPods,
		}[r.URL.Path]
		body, _ := (&fakeCluster{}).Read(context.Background(), what, r.URL.Query().Get("continue"))
		_, _ = w.Write(body)
	})}
	go func() {
		_ = server.Serve(tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}))
	}()
	t.Cleanup(func() { _ = server.Close() })

	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(err)
	check(os.Chmod(dir, 0o700))
	f.reports = filepath.Join(dir, "reports")
	write := func(name, body string) string {
		check(os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
		sum := sha256.Sum256([]byte(body))
		return hex.EncodeToString(sum[:])
	}
	binding, err := json.Marshal(map[string]any{"version": 1, "endpoint": l.Addr().String(), "server_name": "cluster.example",
		"ca_pem":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"cluster_uid": "cluster-uid", "username": "auditor", "token_file": "token",
		"token_sha256": write("token", "secret-token")})
	check(err)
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
`, now.Add(-time.Minute).Format(stamp), now.Add(time.Hour).Format(stamp),
		write("approval.txt", "approved"), write("binding.json", string(binding))))
	write("c.yaml", `version: 1
project: {name: p, environment: production}
scope: {clusters: [prod]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads]}
infra: {kubernetes_connection_file: binding.json}
authorization: {grants_file: grants.yaml, grant_id: G1}
`)
	run, err := authz.Open(t.Context(), filepath.Join(dir, "c.yaml"), authz.SystemClock())
	check(err)
	t.Cleanup(run.Cancel)
	f.guard, err = netguard.Open(run, f.reports)
	check(err)
	t.Cleanup(f.guard.Close)
	return f
}

// The real guard, ledger and TLS over loopback.
func TestPinnedCollection(t *testing.T) {
	f := newGranted(t)
	t.Logf("FIXTURE_PORT=%d", f.port)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	raw, err := Collect(ctx, f.guard, "prod", "application_only")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := infra.ParseK8sSnapshot(raw)
	if err != nil || len(snap.Workloads) != 2 || !snap.Workloads[1].Privileged || f.requests.Load() != 5 {
		t.Fatalf("snapshot=%s err=%v requests=%d", raw, err, f.requests.Load())
	}
	ledgers, err := filepath.Glob(filepath.Join(f.reports, "*", "audit.jsonl"))
	if err != nil || len(ledgers) != 1 {
		t.Fatalf("ledger: %v %v", ledgers, err)
	}
	log, err := os.ReadFile(ledgers[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(log), "secret-token") || strings.Count(string(log), "response_sha256") != 5 {
		t.Fatalf("ledger:\n%s", log)
	}
}

func TestOtherModesSendNothing(t *testing.T) {
	f := newGranted(t)
	for _, mode := range []string{"", "isolated_worker", "none"} {
		if _, err := Collect(context.Background(), f.guard, "prod", mode); err == nil || f.requests.Load() != 0 {
			t.Fatalf("mode %q: err=%v", mode, err)
		}
	}
}

// A caller that cancels in the middle of a collection gets no snapshot and no
// further request is made.
func TestCancelledCollectionStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fakeCluster{}
	f.onRead = func(r netguard.ClusterRead) error {
		if r == netguard.ClusterNamespaces {
			cancel()
		}
		return nil
	}
	raw, err := collect(ctx, f)
	if err == nil || raw != nil || len(f.reads) != 3 {
		t.Fatalf("err=%v reads=%v", err, f.reads)
	}
}
