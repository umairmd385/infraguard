package repo

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

func TestParseGitleaksDropsSecretsAndBoundsFindings(t *testing.T) {
	const plantedSecret = "ghp_SUPERSECRET_CANARY_TOKEN_DO_NOT_RETAIN_999"
	payload := `[
  {
    "RuleID": "github-pat",
    "File": "/repo/config/deploy.env",
    "StartLine": 14,
    "Match": "GITHUB_TOKEN=` + plantedSecret + `",
    "Secret": "` + plantedSecret + `"
  }
]`
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	out := Parse("/tmp/repo", []byte(payload), now)
	if out.Check.State != findings.Fail || len(out.Findings) != 1 {
		t.Fatalf("expected 1 FAIL finding, got %+v", out)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), plantedSecret) {
		t.Fatalf("secret value retained in finding/evidence output: %s", encoded)
	}
	if !strings.Contains(string(encoded), "config/deploy.env") || !strings.Contains(string(encoded), "github-pat") {
		t.Fatalf("missing location metadata in finding output: %s", encoded)
	}
}

func TestParseRejectsMalformedAndMissingBinarySkips(t *testing.T) {
	if out := Parse("/tmp/repo", []byte(`[{"RuleID":`), time.Now()); out.Check.State != findings.Error {
		t.Fatalf("malformed json expected Error, got %+v", out.Check)
	}
	if out := Parse("/tmp/repo", []byte(`[]`), time.Now()); out.Check.State != findings.Pass {
		t.Fatalf("empty array expected Pass, got %+v", out.Check)
	}
	unavail := Run(context.Background(), Request{
		RepoDir:       "/tmp/repo",
		BinSearchDirs: []string{t.TempDir()},
		Runner:        sandbox.Runner{},
	})
	if unavail.Check.State != findings.Skipped || unavail.Check.Reason != "binary_unavailable" {
		t.Fatalf("unbundled gitleaks expected SKIPPED binary_unavailable, got %+v", unavail.Check)
	}

	// Unhandled findings.New error must fail closed as Error, never Pass or zero-value Finding.
	invalidTargetWithSecrets := `[{"RuleID":"tok","File":"/repo/a.env","StartLine":1,"Secret":"x"}]`
	if bad := Parse("", []byte(invalidTargetWithSecrets), time.Now()); bad.Check.State != findings.Error {
		t.Fatalf("empty target with secrets must return Error, got %+v", bad)
	}
	if p := partialOut("", "scanner_limit_reached", nil); p.Check.State != findings.Error || len(p.Findings) != 0 {
		t.Fatalf("partialOut with invalid target must return Error without zero finding, got %+v", p)
	}
}
