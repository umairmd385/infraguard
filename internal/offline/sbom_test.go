package offline

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPinnedAdvisoriesAndSBOM(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	data := []byte(`{"version":"1","generated_at":"2026-01-01T00:00:00Z","source":"test-feed","advisories":[{"id":"TEST-123","package":"example.org/lib","severity":"high","introduced":"v1.0.0","fixed":"v1.2.0"}]}`)
	dbPath := filepath.Join(dir, "advisories")
	if err := os.WriteFile(dbPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if _, err := LoadDatabase(dbPath, hex.EncodeToString(make([]byte, 32)), now); err == nil {
		t.Fatal("accepted wrong digest")
	}
	db, err := LoadDatabase(dbPath, hex.EncodeToString(sum[:]), now)
	if err != nil {
		t.Fatal(err)
	}
	sbom := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"lib","version":"v1.1.0","purl":"pkg:golang/example.org/lib@v1.1.0","bom-ref":"a"},{"name":"lib","version":"v1.2.0","purl":"pkg:golang/example.org/lib@v1.2.0","bom-ref":"b"}],"dependencies":[{"ref":"a","dependsOn":["b"]}]}`
	path := filepath.Join(dir, "bom.json")
	if err := os.WriteFile(path, []byte(sbom), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Assess(path, db)
	if err != nil || r.Incomplete || len(r.Findings) != 1 || r.Findings[0].Advisory != "TEST-123" ||
		len(r.SBOMs) != 1 || len(r.SBOMs[0].Relationships) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	stale, err := LoadDatabase(dbPath, hex.EncodeToString(sum[:]), now.Add(91*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r, err = Assess(path, stale)
	if err != nil || !r.Incomplete || r.SBOMs[0].AdvisoryStatus != "stale" {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = Assess(path)
	if err != nil || !r.Incomplete || r.SBOMs[0].AdvisoryStatus != "not_provided" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestSPDXAndVersionComparison(t *testing.T) {
	a := assessor{seen: map[string]bool{}}
	a.sbom("bom.json", []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-a","name":"lib","versionInfo":"1.0.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:golang/example.org/lib@v1.0.0"}]}]}`), nil)
	if len(a.SBOMs) != 1 || a.SBOMs[0].Format != "SPDX 2.3" || !a.Incomplete {
		t.Fatalf("%+v", a.Result)
	}
	if compareVersion("v1.10.0", "1.9.99") <= 0 || compareVersion("1.0.0", "v1.0.0") != 0 {
		t.Fatal("version ordering")
	}
}

func FuzzSBOM(f *testing.F) {
	for _, seed := range []string{`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`, `{"spdxVersion":"SPDX-2.3","packages":[]}`, `{"bomFormat":`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxFile {
			t.Skip()
		}
		a := assessor{seen: map[string]bool{}}
		a.sbom("bom.json", raw, nil)
	})
}
