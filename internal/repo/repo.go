// Package repo implements M4 offline repository scanning adapters (SCANNER-ADAPTER-SPEC).
// Secrets detected in repository files are never validated or retained in findings,
// evidence, titles, or logs.
package repo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

const checkID = "repo.secrets"

// SandboxRunner executes manifest-verified offline repository scanners.
type SandboxRunner interface {
	Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error)
}

// Request carries runtime inputs for an offline repository scan.
type Request struct {
	RepoDir       string
	Runner        SandboxRunner
	BinSearchDirs []string
	Now           time.Time
}

// Output summarizes one repository scan execution.
type Output struct {
	Check    findings.Check
	Findings []findings.Finding
}

type gitleaksItem struct {
	RuleID    string `json:"RuleID"`
	File      string `json:"File"`
	StartLine int    `json:"StartLine"`
	Match     string `json:"Match"`  // deliberately ignored and never stored
	Secret    string `json:"Secret"` // deliberately ignored and never stored
}

func findVerifiedBinary(tool string, searchDirs []string) (sandbox.Entry, string, bool) {
	m, err := sandbox.EmbeddedManifest()
	if err != nil {
		return sandbox.Entry{}, "", false
	}
	plat := runtime.GOOS + "/" + runtime.GOARCH
	if len(searchDirs) == 0 {
		searchDirs = []string{"/usr/local/bin", "/usr/bin"}
	}
	for _, e := range m.Entries {
		if e.Name != tool || e.Platform != plat || e.Class != "offline" {
			continue
		}
		for _, dir := range searchDirs {
			candidate := filepath.Join(dir, tool)
			if f, err := sandbox.VerifyBinary(e, candidate); err == nil {
				_ = f.Close()
				return e, candidate, true
			}
		}
	}
	return sandbox.Entry{}, "", false
}

// Run executes the sandboxed offline Gitleaks repository adapter.
func Run(ctx context.Context, req Request) Output {
	entry, hostPath, ok := findVerifiedBinary("gitleaks", req.BinSearchDirs)
	if !ok {
		return Output{Check: findings.Check{
			ID: checkID, Version: "1", Target: req.RepoDir,
			State: findings.Skipped, Reason: "binary_unavailable",
		}}
	}
	if req.Runner == nil {
		return errorOut(req.RepoDir, "failed")
	}
	// Run completely offline with repository git/config hooks ignored (--no-git, stdout JSON report).
	res, err := req.Runner.Run(ctx, sandbox.Spec{
		Entry:    entry,
		HostPath: hostPath,
		Flags:    []string{"detect", "--no-git", "--source", "/repo", "--report-format", "json", "--report-path", "-", "--exit-code", "0"},
		RepoDir:  req.RepoDir,
	})
	if err != nil {
		if errors.Is(err, sandbox.ErrOutputLimit) {
			return partialOut(req.RepoDir, "scanner_limit_reached", nil)
		}
		if ctx.Err() != nil {
			return errorOut(req.RepoDir, "timeout")
		}
		return errorOut(req.RepoDir, "failed")
	}
	if res.ExitCode != 0 {
		return errorOut(req.RepoDir, "failed")
	}
	return Parse(req.RepoDir, res.Stdout, req.Now)
}

// Parse strictly decodes Gitleaks JSON output and strips all secret/match values.
func Parse(repoTarget string, raw []byte, now time.Time) Output {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_ = now
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return passOut(repoTarget)
	}
	var items []gitleaksItem
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&items); err != nil {
		return errorOut(repoTarget, "failed")
	}
	if dec.More() {
		return errorOut(repoTarget, "failed")
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return errorOut(repoTarget, "failed")
	}

	if len(items) == 0 {
		return passOut(repoTarget)
	}
	var outFinds []findings.Finding
	partial := false
	seen := map[string]bool{}
	for _, it := range items {
		if len(outFinds) >= findings.MaxFindingsPerCheck {
			partial = true
			break
		}
		rule := cleanToken(it.RuleID, "secret-rule")
		file := cleanPath(it.File)
		line := max(0, it.StartLine)
		key := rule + ":" + file + ":" + strconv.Itoa(line)
		if seen[key] {
			continue
		}
		seen[key] = true
		// Never retain secret or match strings; record only rule and file/line location.
		f, ferr := findings.New(findings.Input{
			CheckID:      checkID,
			CheckVersion: "1",
			Key:          key,
			State:        findings.Fail,
			Asset:        findings.Asset{Kind: "repository", Name: repoTarget},
			Severity:     "high",
			Confidence:   "medium",
			Title:        "Potential secret (" + rule + ") in " + file + ":" + strconv.Itoa(line),
			Impact:       "Committed credentials or tokens inside repository history or files may allow unauthorized access.",
			Verification: "Inspect " + file + ":" + strconv.Itoa(line) + " and re-run repository secret scan after credential rotation and removal.",
			Remediation:  findings.Remediation{General: "Revoke/rotate the exposed credential immediately, remove it from repository files, and inject secrets at runtime."},
		})
		if ferr == nil {
			outFinds = append(outFinds, f)
		}
	}
	if len(outFinds) == 0 {
		return passOut(repoTarget)
	}
	if partial {
		return partialOut(repoTarget, "scanner_limit_reached", outFinds)
	}
	return Output{
		Check: findings.Check{
			ID:               checkID,
			Version:          "1",
			Target:           repoTarget,
			State:            findings.Fail,
			Completeness:     findings.Complete,
			EndpointCoverage: findings.Unverified,
			Observations:     []findings.Observation{{ID: "sandbox:gitleaks", Status: findings.Observed}},
		},
		Findings: outFinds,
	}
}

func passOut(target string) Output {
	return Output{Check: findings.Check{
		ID:               checkID,
		Version:          "1",
		Target:           target,
		State:            findings.Pass,
		Completeness:     findings.Complete,
		EndpointCoverage: findings.Unverified,
		Observations:     []findings.Observation{{ID: "sandbox:gitleaks", Status: findings.Observed}},
	}}
}

func partialOut(target, reason string, finds []findings.Finding) Output {
	state := findings.Warning
	if len(finds) > 0 {
		state = findings.Fail
	}
	if len(finds) == 0 {
		f, _ := findings.New(findings.Input{
			CheckID: checkID, CheckVersion: "1", Key: reason, State: findings.Warning,
			Asset:    findings.Asset{Kind: "repository", Name: target},
			Severity: "info", Confidence: "high",
			Title:       "Repository scan bounded (" + reason + ")",
			Impact:      "Scan output was bounded by safety limits.",
			Remediation: findings.Remediation{General: "Split large repositories or review scanner coverage."},
		})
		finds = []findings.Finding{f}
	}
	return Output{
		Check: findings.Check{
			ID:               checkID,
			Version:          "1",
			Target:           target,
			State:            state,
			Reason:           reason,
			Completeness:     findings.Partial,
			EndpointCoverage: findings.Unverified,
			Observations:     []findings.Observation{{ID: "sandbox:gitleaks", Status: findings.Observed}},
		},
		Findings: finds,
	}
}

func errorOut(target, reason string) Output {
	return Output{Check: findings.Check{
		ID: checkID, Version: "1", Target: target, State: findings.Error, Reason: reason,
	}}
}

func cleanToken(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

func cleanPath(p string) string {
	p = strings.TrimPrefix(strings.TrimSpace(p), "/repo/")
	if p == "" {
		return "unknown"
	}
	if len(p) > 200 {
		return p[:200]
	}
	return p
}
