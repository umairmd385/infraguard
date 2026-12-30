//go:build linux

package authz

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPinnedClusterBindingIsWatched(t *testing.T) {
	f := newFixture(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start.Add(-time.Hour), NotAfter: start.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	must(t, err)
	token := "test-token"
	f.write(filepath.Join(f.dir, "token"), token)
	doc, err := json.Marshal(map[string]any{"version": 1, "endpoint": "192.0.2.1:443", "server_name": "cluster.example",
		"ca_pem":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"cluster_uid": "uid", "username": "auditor", "token_file": "token", "token_sha256": sum(token)})
	must(t, err)
	f.write(filepath.Join(f.dir, "binding.json"), string(doc))
	f.configBody = `version: 1
project: {name: p, environment: production}
scope: {clusters: [prod-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads]}
infra: {kubernetes_connection_file: binding.json}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
`
	f.grantsBody = `version: 1
grants:
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [prod-eks]
    activities: [k8s-readonly-audit]
    not_before: "2026-12-10T12:00:00Z"
    not_after: "2026-12-10T13:00:00Z"
    approved_by: sec
    reference: CHG-2
    document: approvals/a.txt
    document_sha256: ` + sum(f.txt) + "\n    connection_sha256: " + sum(string(doc)) + "\n    connection_isolation: application_only\n"
	f.flush()
	r := f.mustOpen(newClock())
	b, ok := r.KubernetesBinding()
	if !ok || b.Token != token || r.Digests()["connection"] != sum(string(doc)) {
		t.Fatal("binding not pinned")
	}
	if got := r.ConnectionIsolation(); got != "application_only" {
		t.Fatalf("isolation=%q", got)
	}
	enforced := f.grantsBody
	f.grantsBody = strings.Replace(enforced, "connection_isolation: application_only", "connection_isolation: isolated_worker", 1)
	f.flush()
	if _, err := f.open(newClock()); err == nil {
		t.Fatal("accepted the removed isolated_worker mode")
	}
	f.grantsBody = enforced
	f.flush()
	r = f.mustOpen(newClock())
	f.write(filepath.Join(f.dir, "token"), "changed")
	if !errors.Is(r.Check(), ErrChanged) {
		t.Fatal("token replacement did not revoke run")
	}
	if _, err = f.open(newClock()); err == nil {
		t.Fatal("accepted changed token")
	}
	f.write(filepath.Join(f.dir, "token"), token)
	f.grantsBody = strings.Replace(f.grantsBody, sum(string(doc)), sum("wrong"), 1)
	f.flush()
	if _, err = f.open(newClock()); err == nil {
		t.Fatal("accepted unpinned binding")
	}
	f.grantsBody = strings.Replace(f.grantsBody, sum("wrong"), sum(string(doc)), 1)
	f.grantsBody = strings.Replace(f.grantsBody, "    connection_isolation: application_only\n", "", 1)
	f.flush()
	if _, err = f.open(newClock()); err == nil {
		t.Fatal("accepted collection without explicit isolation acknowledgement")
	}
}
