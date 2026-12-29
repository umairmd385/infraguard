package supplychain

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
)

type memFile struct{ bytes.Buffer }

func (*memFile) Sync() error { return nil }

func sampleReport(runID string, when time.Time) []byte {
	rep := findings.Report{
		SchemaVersion:    findings.SchemaVersion,
		ToolVersion:      "v1.0.0",
		RunID:            runID,
		Activity:         "host",
		Network:          "local",
		TrustStore:       "debian-ca-certificates",
		TrustStoreSHA256: strings.Repeat("1", 64),
		Modules:          []string{"docker-daemon", "host-sysctl", "host-ssh"},
		Digests:          map[string]string{"config": strings.Repeat("2", 64)},
		Policy:           findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:            when,
		End:              when.Add(time.Second),
		Execution:        "complete",
		Outcome:          "no_findings",
		Coverage:         findings.Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1},
		Checks:           []findings.Check{{ID: "host.docker", Version: "1", Target: "node-1", State: findings.Pass, Completeness: findings.Complete, EndpointCoverage: findings.Unverified, Observations: []findings.Observation{{ID: "snapshot:host", Status: findings.Observed}}}},
	}
	b, _ := json.Marshal(rep)
	return b
}

func makeLedger(t *testing.T, runID string, reportRaw []byte, when time.Time) []byte {
	t.Helper()
	var buf memFile
	l, err := audit.New(&buf, runID, 1000, func() time.Time { return when })
	if err != nil {
		t.Fatal(err)
	}
	repSHA := sha256Hex(reportRaw)
	if err := l.Append("report-publishing", map[string]string{"sha256": repSHA}); err != nil {
		t.Fatal(err)
	}
	if err := l.Append("run-end", map[string]string{"sha256": repSHA, "execution": "complete"}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRepoSBOMAndLicensePolicy(t *testing.T) {
	goMod, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := DefaultLicensePolicy()
	if err != nil {
		t.Fatal(err)
	}
	root, deps, err := ParseGoModRequirements(goMod)
	if err != nil {
		t.Fatal(err)
	}
	bom, err := GenerateSBOM(root, "v1.0.0", deps, pol, time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateSBOM failed: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" || len(bom.Components) != len(deps) {
		t.Fatalf("unexpected SBOM: format=%s spec=%s components=%d/%d", bom.BOMFormat, bom.SpecVersion, len(bom.Components), len(deps))
	}

	// Copyleft or unvetted license must be rejected.
	_, err = GenerateSBOM(root, "v1.0.0", []ModuleDep{{Path: "example.com/gpl", Version: "v1.0.0"}}, pol, time.Now())
	if !errors.Is(err, ErrLicenseViolation) {
		t.Fatalf("unknown module error = %v, want ErrLicenseViolation", err)
	}
	badPol := pol
	badPol.ModuleLicenses = map[string]string{root: "Apache-2.0", "github.com/evil/lib": "GPL-3.0-only"}
	_, err = GenerateSBOM(root, "v1.0.0", []ModuleDep{{Path: "github.com/evil/lib", Version: "v0.1.0"}}, badPol, time.Now())
	if !errors.Is(err, ErrLicenseViolation) {
		t.Fatalf("copyleft license error = %v, want ErrLicenseViolation", err)
	}
}

func TestEd25519ArtifactSigningAndTamperRejection(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 64 || len(priv) != 128 {
		t.Fatalf("unexpected hex key sizes: pub=%d priv=%d", len(pub), len(priv))
	}
	payload := []byte("infraguard release artifact bytes")
	sig, err := SignBytes("infraguard-linux-amd64", payload, priv, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSignature(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBytes(payload, parsed); err != nil {
		t.Fatalf("VerifyBytes failed: %v", err)
	}
	if err := VerifyBytes([]byte("tampered artifact"), parsed); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered artifact error = %v, want ErrSignature", err)
	}
	badSig := parsed
	badSig.SignatureHex = strings.Repeat("0", len(parsed.SignatureHex))
	if err := VerifyBytes(payload, badSig); !errors.Is(err, ErrSignature) {
		t.Fatalf("forged signature error = %v, want ErrSignature", err)
	}
}

func TestSBOMDoesNotMisrepresentGoModuleSumAsArtifactHash(t *testing.T) {
	policy, err := DefaultLicensePolicy()
	if err != nil {
		t.Fatal(err)
	}
	bom, err := GenerateSBOM("github.com/umairmd385/infraguard", "v1", []ModuleDep{{
		Path: "github.com/miekg/dns", Version: "v1.1.74", Sum: "h1:example",
	}}, policy, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	comp := bom.Components[0]
	if len(comp.Hashes) != 0 || len(comp.Properties) != 1 || comp.Properties[0].Name != "go:module:sum" || comp.Properties[0].Value != "h1:example" {
		t.Fatalf("incorrect module checksum representation: %+v", comp)
	}
}

func TestAuditAnchorDetectsFullDirectoryRewrite(t *testing.T) {
	runID := strings.Repeat("a", 32)
	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	rep1 := sampleReport(runID, now)
	aud1 := makeLedger(t, runID, rep1, now)

	receipt, err := ComputeAuditAnchor(runID, aud1, rep1, now)
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignAnchor(receipt, priv)
	if err != nil {
		t.Fatal(err)
	}
	rawReceipt, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAnchor(rawReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAnchorBytes(runID, aud1, rep1, parsed); err != nil {
		t.Fatalf("valid anchor verification failed: %v", err)
	}

	// Adversary rewrites the entire ledger + report from scratch with valid hashes.
	rep2 := sampleReport(runID, now.Add(time.Minute))
	aud2 := makeLedger(t, runID, rep2, now.Add(time.Minute))
	if err := VerifyAnchorBytes(runID, aud2, rep2, parsed); !errors.Is(err, ErrAnchor) {
		t.Fatalf("full ledger rewrite was not detected: err=%v", err)
	}
}

func TestAnchorSignerMustMatchIndependentKey(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	unsigned := AnchorReceipt{Version: AnchorVersion, RootDigest: strings.Repeat("a", 64)}
	signed, err := SignAnchor(unsigned, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckAnchorSigner(signed, pub); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		receipt AnchorReceipt
		key     string
	}{
		{signed, other}, {unsigned, pub}, {signed, "invalid"},
	} {
		if err := CheckAnchorSigner(tc.receipt, tc.key); !errors.Is(err, ErrAnchor) {
			t.Errorf("expected signer rejection, got %v", err)
		}
	}
	if _, err := SignAnchor(unsigned, priv[:64]+strings.Repeat("0", 64)); !errors.Is(err, ErrAnchor) {
		t.Fatalf("inconsistent private key accepted: %v", err)
	}
	if _, err := SignAnchor(unsigned, priv[:64]); err != nil {
		t.Fatalf("seed rejected: %v", err)
	}
}

func TestReceiptAndSignatureRejectTrailingJSON(t *testing.T) {
	for _, suffix := range []string{"{}", " null", " garbage", "]"} {
		if _, err := ParseAnchor([]byte("{}" + suffix)); !errors.Is(err, ErrAnchor) {
			t.Errorf("anchor accepted suffix %q: %v", suffix, err)
		}
		if _, err := ParseSignature([]byte("{}" + suffix)); !errors.Is(err, ErrSignature) {
			t.Errorf("signature accepted suffix %q: %v", suffix, err)
		}
	}
	if _, err := ParseAnchor([]byte("{} \n\t")); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"version":"a","version":"b"}`, `{"version":"a","Version":"b"}`} {
		if _, err := ParseAnchor([]byte(raw)); !errors.Is(err, ErrAnchor) {
			t.Errorf("duplicate anchor field accepted: %s", raw)
		}
		if _, err := ParseSignature([]byte(raw)); !errors.Is(err, ErrSignature) {
			t.Errorf("duplicate signature field accepted: %s", raw)
		}
	}
}

func TestAnchorRejectsReportForAnotherRun(t *testing.T) {
	runID := strings.Repeat("a", 32)
	now := time.Unix(1700000000, 0).UTC()
	report := sampleReport(strings.Repeat("b", 32), now)
	ledger := makeLedger(t, runID, report, now)
	if _, err := ComputeAuditAnchor(runID, ledger, report, now); !errors.Is(err, ErrAnchor) {
		t.Fatalf("mismatched report accepted: %v", err)
	}
}
