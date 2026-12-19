// Package active implements M4 grant-gated active scanner adapters (SCANNER-ADAPTER-SPEC, M4-S).
package active

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

// Closed mapping of planned active checks to manifest tool and required grant activity.
var specByCheck = map[string]struct {
	tool     string
	activity string
}{
	"active.port-scan":         {tool: "nmap", activity: "port-scan-tcp-connect"},
	"active.service-detection": {tool: "nmap", activity: "service-detection"},
	"active.vuln-check":        {tool: "nuclei", activity: "vuln-check-reviewed"},
	"active.web-passive":       {tool: "zap", activity: "web-passive-scan"},
}

// SandboxRunner runs active tools inside M4-S namespaces.
type SandboxRunner interface {
	Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error)
}

// Request carries runtime inputs derived strictly from the authorized Run Snapshot.
type Request struct {
	CheckID           string
	Target            string // canonical domain or CIDR
	ScanTarget        string // optional verified IP literal for sandboxed scanner dial
	AssetKind         string // "domain" or "cidr"
	ResolvedIPs       []string
	GrantedActivities []string
	GrantPorts        []uint16
	EgressSocket      string
	Runner            SandboxRunner
	BinSearchDirs     []string
	Now               time.Time
}

// Output summarizes one active check execution.
type Output struct {
	Check    findings.Check
	Findings []findings.Finding
}

// GrantPermits reports whether grantedActivities includes the exact activity
// required by checkID (M4 grant activity enforcement).
func GrantPermits(checkID string, grantedActivities []string) bool {
	sp, ok := specByCheck[checkID]
	return ok && slices.Contains(grantedActivities, sp.activity)
}

// Run enforces grant activity permission, verifies active binary manifest entry,
// constructs closed arguments from Snapshot ports/targets, and parses bounded output.
func Run(ctx context.Context, req Request) Output {
	sp, ok := specByCheck[req.CheckID]
	if !ok {
		return errorOut(req.CheckID, req.Target, "not_implemented")
	}
	if !GrantPermits(req.CheckID, req.GrantedActivities) || len(req.GrantPorts) == 0 || len(req.GrantPorts) > 1024 {
		return errorOut(req.CheckID, req.Target, "grant_activity_denied")
	}
	if err := sandbox.ValidateDataArg(req.Target); err != nil {
		return errorOut(req.CheckID, req.Target, "invalid_target")
	}
	scanTarget := req.Target
	if req.ScanTarget != "" {
		if err := sandbox.ValidateDataArg(req.ScanTarget); err != nil {
			return errorOut(req.CheckID, req.Target, "invalid_target")
		}
		scanTarget = req.ScanTarget
	}
	entry, hostPath, found := findVerifiedActiveBinary(sp.tool, req.BinSearchDirs)
	if !found {
		return Output{Check: findings.Check{
			ID: req.CheckID, Version: "1", Target: req.Target,
			State: findings.Skipped, Reason: "binary_unavailable",
		}}
	}
	if req.Runner == nil || req.EgressSocket == "" {
		return errorOut(req.CheckID, req.Target, "refused")
	}

	flags := buildFlags(req.CheckID, req.GrantPorts)
	res, err := req.Runner.Run(ctx, sandbox.Spec{
		Entry:        entry,
		HostPath:     hostPath,
		Flags:        flags,
		DataArgs:     []string{scanTarget},
		EgressSocket: req.EgressSocket,
	})
	if err != nil {
		if errors.Is(err, sandbox.ErrOutputLimit) {
			return partialOut(req.CheckID, req.Target, sp.tool, "scanner_limit_reached")
		}
		if ctx.Err() != nil {
			return errorOut(req.CheckID, req.Target, "timeout")
		}
		return errorOut(req.CheckID, req.Target, "failed")
	}
	if res.ExitCode != 0 {
		return errorOut(req.CheckID, req.Target, "failed")
	}
	return parseOutput(req.CheckID, sp.tool, req.Target, req.AssetKind, req.ResolvedIPs, res.Stdout, req.Now)
}

func buildFlags(checkID string, ports []uint16) []string {
	var pList []string
	for _, p := range ports {
		pList = append(pList, strconv.Itoa(int(p)))
	}
	portSpec := strings.Join(pList, ",")
	switch checkID {
	case "active.port-scan":
		return []string{"-sT", "-Pn", "-n", "--proxies", "http:///run/egress.sock", "-p", portSpec, "-oX", "-"}
	case "active.service-detection":
		return []string{"-sT", "-sV", "--version-light", "-Pn", "-n", "--proxies", "http:///run/egress.sock", "-p", portSpec, "-oX", "-"}
	case "active.vuln-check":
		return []string{"-duc", "-no-interactsh", "-jsonl", "-silent", "-target"}
	case "active.web-passive":
		return []string{"-cmd", "-quickurl"}
	default:
		return nil
	}
}

func findVerifiedActiveBinary(tool string, searchDirs []string) (sandbox.Entry, string, bool) {
	m, err := sandbox.EmbeddedManifest()
	if err != nil {
		return sandbox.Entry{}, "", false
	}
	plat := runtime.GOOS + "/" + runtime.GOARCH
	if len(searchDirs) == 0 {
		searchDirs = []string{"/usr/local/bin", "/usr/bin"}
	}
	for _, e := range m.Entries {
		if e.Name != tool || e.Platform != plat || e.Class != "active" {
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

// ParseOutput decodes bounded structured JSON lines from an active adapter.
func ParseOutput(checkID, tool, target, assetKind string, raw []byte, now time.Time) Output {
	return parseOutput(checkID, tool, target, assetKind, nil, raw, now)
}

func parseOutput(checkID, tool, target, assetKind string, resolvedIPs []string, raw []byte, now time.Time) Output {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_ = now
	if assetKind == "" {
		assetKind = "domain"
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return passOut(checkID, target, tool)
	}
	var records []struct {
		Key      string `json:"key"`
		Severity string `json:"severity"`
		Title    string `json:"title"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&records); err != nil {
		return errorOut(checkID, target, "failed")
	}
	if dec.More() {
		return errorOut(checkID, target, "failed")
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return errorOut(checkID, target, "failed")
	}
	if len(records) == 0 {
		return passOut(checkID, target, tool)
	}
	var finds []findings.Finding
	for _, rec := range records {
		if len(finds) >= findings.MaxFindingsPerCheck {
			return partialOut(checkID, target, tool, "scanner_limit_reached")
		}
		sev := rec.Severity
		if sev == "" {
			sev = "info"
		}
		f, err := findings.New(findings.Input{
			CheckID: checkID, CheckVersion: "1", Key: rec.Key, State: findings.Warning,
			Asset:    findings.Asset{Kind: assetKind, Name: target, ResolvedIPs: resolvedIPs},
			Severity: sev, Confidence: "medium", Title: rec.Title,
			Impact:       "Active observation reported by sandboxed scanner " + tool + ".",
			Verification: "Re-run the authorized active check after verifying intended exposure.",
			Remediation:  findings.Remediation{General: "Verify service/template exposure against intended deployment baseline."},
		})
		if err == nil {
			finds = append(finds, f)
		}
	}
	return Output{
		Check: findings.Check{
			ID: checkID, Version: "1", Target: target, State: findings.Warning,
			Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
			Observations: []findings.Observation{{ID: "sandbox:" + tool, Status: findings.Observed}},
		},
		Findings: finds,
	}
}

func passOut(checkID, target, tool string) Output {
	return Output{Check: findings.Check{
		ID: checkID, Version: "1", Target: target, State: findings.Pass,
		Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
		Observations: []findings.Observation{{ID: "sandbox:" + tool, Status: findings.Observed}},
	}}
}

func partialOut(checkID, target, tool, reason string) Output {
	f, _ := findings.New(findings.Input{
		CheckID: checkID, CheckVersion: "1", Key: reason, State: findings.Warning,
		Asset:    findings.Asset{Kind: "domain", Name: target},
		Severity: "info", Confidence: "high",
		Title:       "Active scan bounded (" + reason + ")",
		Impact:      "Active scanner output exceeded resource limit.",
		Remediation: findings.Remediation{General: "Narrow active scope or port range and retry."},
	})
	return Output{
		Check: findings.Check{
			ID: checkID, Version: "1", Target: target, State: findings.Warning, Reason: reason,
			Completeness: findings.Partial, EndpointCoverage: findings.Unverified,
			Observations: []findings.Observation{{ID: "sandbox:" + tool, Status: findings.Observed}},
		},
		Findings: []findings.Finding{f},
	}
}

func errorOut(checkID, target, reason string) Output {
	return Output{Check: findings.Check{
		ID: checkID, Version: "1", Target: target, State: findings.Error, Reason: reason,
	}}
}
