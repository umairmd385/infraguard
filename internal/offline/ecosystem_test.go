package offline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"
)

func TestPinnedMultiEcosystemAdvisories(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	raw := []byte(`{"version":"2","generated_at":"2026-01-02T12:00:00Z","source":"synthetic","advisories":[{"ecosystem":"npm","id":"TEST-123","package":"@scope/pkg","severity":"high","introduced":"1.0.0","fixed":"1.2.0"},{"ecosystem":"cargo","id":"TEST-456","package":"example-crate","severity":"medium","fixed":"2.0.0"}]}`)
	sum := sha256.Sum256(raw)
	db, err := ParseDatabase(raw, hex.EncodeToString(sum[:]), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseDatabase(raw, fmt.Sprintf("%064d", 0), now); err == nil {
		t.Fatal("accepted incorrect pin")
	}
	a := assessor{seen: map[string]bool{}}
	a.sbom("bom.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"pkg","version":"1.1.0","purl":"pkg:npm/%40scope/pkg@1.1.0","licenses":[{"license":{"id":"MIT"}}]},{"name":"example-crate","version":"2.0.0","purl":"pkg:cargo/example-crate@2.0.0"}]}`), db)
	if a.Incomplete || len(a.Findings) != 1 || a.Findings[0].Advisory != "TEST-123" || len(a.SBOMs) != 1 {
		t.Fatalf("%+v", a.Result)
	}
	if len(a.SBOMs[0].Components[0].Licenses) != 1 {
		t.Fatal("missing license")
	}
	a.sbom("unsupported.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"pkg","version":"1.0.0","purl":"pkg:pypi/pkg@1.0.0"}]}`), db)
	if !a.Incomplete {
		t.Fatal("unsupported ecosystem reported complete")
	}
}

func TestSecretEvidenceDoesNotContainValue(t *testing.T) {
	a := assessor{seen: map[string]bool{}}
	value := "glpat-" + "Ab12Cd34Ef56Gh78Ij90"
	a.secrets("config.env", []byte(value))
	if len(a.Findings) != 1 || a.Findings[0].RuleID != "secret-gitlab-token" {
		t.Fatal(a.Findings)
	}
	for _, f := range a.Findings {
		if f.Title == value || f.Path == value || f.Remediation == value {
			t.Fatal("secret in finding")
		}
	}
}
