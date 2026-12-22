//go:build linux

package netguard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func activeConfigWithGrant(t *testing.T, dnsAddr, domain, cidr, tok string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	docBytes := []byte("signed approval pdf bytes")
	sum := sha256.Sum256(docBytes)
	if err := os.WriteFile(filepath.Join(dir, "approval.pdf"), docBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	nb := now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	na := now.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")
	grants := `version: 1
grants:
  - id: GR-M4-01
    activity: active
    network: public
    assets: [` + domain + `]
    cidrs: [` + cidr + `]
    ports: [443]
    activities: [port-scan-tcp-connect]
    verification_token: ` + tok + `
    not_before: ` + nb + `
    not_after: ` + na + `
    approved_by: "secops"
    reference: "TICKET-42"
    document: approval.pdf
    document_sha256: ` + hex.EncodeToString(sum[:]) + `
    provider_terms_acknowledged: true
`
	if err := os.WriteFile(filepath.Join(dir, "grants.yaml"), []byte(grants), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := `version: 1
project: {name: m4-test, environment: test}
scope: {domains: [` + domain + `]}
assessment: {activity: active, network: public, modules: [port-scan], dns_timeout: 1s}
authorization: {grants_file: grants.yaml, grant_id: GR-M4-01}
dns: {resolver: "` + dnsAddr + `"}
`
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func TestVerifyControlPublicActiveTXTOwnershipAndCIDRPinning(t *testing.T) {
	dnsSrv := newServer(t)
	tok := "VERIFICATION_SECRET_TOKEN_123456"
	cfgPath := activeConfigWithGrant(t, dnsSrv.addr, app, "93.184.216.0/24", tok)

	// 1. Missing TXT proof fails with ErrControlProof.
	dnsSrv.set(zone(map[string][]string{
		"_infraguard." + app + ". TXT": {`_infraguard.` + app + `. 60 IN TXT "wrong-value"`},
		app + ". A":                    {app + `. 60 IN A 93.184.216.34`},
	}))
	g1, _, _, _ := newGuardAt(t, cfgPath)
	h1 := passiveIssue(t, g1, "active.port-scan", app, "control:verify", "active:egress")
	if _, err := g1.VerifyControl(t.Context(), h1); !errors.Is(err, ErrControlProof) {
		t.Fatalf("missing TXT got %v, want ErrControlProof", err)
	}

	// 2. Valid TXT proof, but resolved IP outside grant CIDR (198.51.100.10) fails with ErrBlocked.
	dnsSrv.set(zone(map[string][]string{
		"_infraguard." + app + ". TXT": {`_infraguard.` + app + `. 60 IN TXT "infraguard-verify=` + tok + `"`},
		app + ". A":                    {app + `. 60 IN A 198.51.100.10`},
	}))
	g2, _, _, _ := newGuardAt(t, cfgPath)
	h2 := passiveIssue(t, g2, "active.port-scan", app, "control:verify", "active:egress")
	if _, err := g2.VerifyControl(t.Context(), h2); !errors.Is(err, ErrBlocked) {
		t.Fatalf("out-of-grant IP got %v, want ErrBlocked", err)
	}

	// 3. Valid TXT proof AND resolved IP inside grant CIDR succeeds and never logs secret token.
	dnsSrv.set(zone(map[string][]string{
		"_infraguard." + app + ". TXT": {`_infraguard.` + app + `. 60 IN TXT "infraguard-verify=` + tok + `"`},
		app + ". A":                    {app + `. 60 IN A 93.184.216.34`},
	}))
	g3, fs3, _, _ := newGuardAt(t, cfgPath)
	h3 := passiveIssue(t, g3, "active.port-scan", app, "control:verify", "active:egress")
	addrs, err := g3.VerifyControl(t.Context(), h3)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
		t.Fatalf("valid VerifyControl failed: addrs=%v err=%v", addrs, err)
	}
	for _, rec := range fs3.log() {
		if strings.Contains(rec, tok) {
			t.Fatalf("audit ledger leaked verification_token: %s", rec)
		}
	}

	// 4. Active CIDR target overlapping exclude_cidrs must fail closed with ErrBlocked.
	cfgDir := filepath.Dir(cfgPath)
	exCfg := `version: 1
project: {name: m4-ex, environment: test}
scope:
  cidrs: [93.184.216.0/26]
  exclude_cidrs: [93.184.216.8/29]
assessment: {activity: active, network: public, modules: [port-scan], dns_timeout: 1s}
authorization: {grants_file: grants.yaml, grant_id: GR-M4-01}
dns: {resolver: "` + dnsSrv.addr + `"}
`
	exPath := filepath.Join(cfgDir, "ex.yaml")
	if err := os.WriteFile(exPath, []byte(exCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	g4, _, _, _ := newGuardAt(t, exPath)
	h4 := passiveIssue(t, g4, "active.port-scan", "93.184.216.0/26", "control:verify", "active:egress")
	if _, err := g4.VerifyControl(t.Context(), h4); !errors.Is(err, ErrBlocked) {
		t.Fatalf("excluded CIDR overlap got %v, want ErrBlocked", err)
	}
}
