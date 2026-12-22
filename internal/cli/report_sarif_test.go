package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	infrascripts "github.com/umairmd385/infraguard/scripts/infra"
)

func TestDiscoverScriptIsPrintedByteForByte(t *testing.T) {
	want, err := infrascripts.Collectors.ReadFile("discover.sh")
	if err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := Run([]string{"discover-script"}, &out, &errs, env(nil)); code != ExitOK || !bytes.Equal(out.Bytes(), want) || errs.Len() != 0 {
		t.Fatalf("code=%d len=%d want=%d stderr=%s", code, out.Len(), len(want), errs.String())
	}
	if code, _, _ := run(env(nil), "discover-script", "extra"); code != ExitInvalid {
		t.Fatalf("extra argument: code=%d", code)
	}
}

func TestReportFormats(t *testing.T) {
	for format, want := range map[string]bool{"html": true, "sarif": true, "json": false, "": false} {
		if _, _, ok := parseReportFlags([]string{"--input", "r.json", "--format", format}); ok != want {
			t.Errorf("format %q accepted=%v", format, ok)
		}
	}
}

func TestReportWritesSARIF(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "report.json")
	rep := findings.Report{
		SchemaVersion: findings.SchemaVersion, ToolVersion: "dev", RunID: strings.Repeat("ab", 16),
		Activity: "baseline", Network: "public", TrustStore: "debian-ca-certificates",
		TrustStoreSHA256: strings.Repeat("1", 64), Modules: []string{"dns", "email", "tls", "http"},
		Digests: map[string]string{"config": strings.Repeat("0", 64)},
		Policy:  findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Start:   time.Unix(1, 0).UTC(), End: time.Unix(2, 0).UTC(),
		Execution: "aborted", Outcome: "undetermined", Coverage: findings.Coverage{Status: "insufficient"},
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(env(nil), "report", "--input", path, "--format", "sarif")
	if code != 4 || !strings.Contains(out, `"version": "2.1.0"`) || !strings.Contains(out, `"executionSuccessful": false`) ||
		!strings.Contains(errs, "warning") {
		t.Fatalf("code=%d out=%s err=%s", code, out, errs)
	}
}
