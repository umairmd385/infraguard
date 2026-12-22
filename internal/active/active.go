// Package active implements M4 grant-gated active scanner adapters (SCANNER-ADAPTER-SPEC, M4-S).
package active

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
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

// EgressCapabilityFor declares the mandatory network containment contract per active check.
func EgressCapabilityFor(checkID string) sandbox.EgressCapability {
	switch checkID {
	case "active.port-scan", "active.service-detection":
		return sandbox.EgressCapability{
			Transport:          "unix-connect",
			ProxyMechanism:     "unix-socket",
			DNSBehavior:        "disabled",
			RedirectPolicy:     "disabled",
			RequiresProxyProof: true,
		}
	case "active.vuln-check", "active.web-passive":
		return sandbox.EgressCapability{
			Transport:          "http-connect-loopback",
			ProxyMechanism:     "loopback-bridge",
			DNSBehavior:        "proxy-enforced",
			RedirectPolicy:     "disabled",
			RequiresProxyProof: true,
		}
	default:
		return sandbox.EgressCapability{}
	}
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

// unreviewed checks have no invocation that meets S19: Nuclei needs a reviewed
// template allowlist, and ZAP's quick scan attacks its target. Nmap does not
// scan ports through a proxy: -sT ignores --proxies, so in the sandbox every
// port would look closed and an exposed one would pass. They stay off, whatever
// the manifest holds, until an invocation exists. Their parsers are kept.
var unreviewed = map[string]string{
	"active.port-scan":         "proxy_path_unproven",
	"active.service-detection": "proxy_path_unproven",
	"active.vuln-check":        "templates_unreviewed",
	"active.web-passive":       "passive_mode_unavailable",
}

// commandLines holds the reviewed fixed flags of each check that may run, given
// the granted ports. A check without one is refused.
var commandLines = map[string]func(ports []uint16) []string{}

// Preflight reports whether the check could run: granted, reviewed, and with a
// verified binary. If not, the output is its result. It starts nothing, so it
// comes before the check's proxy.
func Preflight(req Request) (Output, bool) {
	_, out, ready := prepare(req)
	return out, ready
}

func prepare(req Request) (spec sandbox.Spec, out Output, ready bool) {
	no := func(out Output) (sandbox.Spec, Output, bool) { return sandbox.Spec{}, out, false }
	skipped := func(reason string) (sandbox.Spec, Output, bool) {
		return no(Output{Check: findings.Check{ID: req.CheckID, Version: "1", Target: req.Target, State: findings.Skipped, Reason: reason}})
	}
	sp, ok := specByCheck[req.CheckID]
	if !ok {
		return no(errorOut(req.CheckID, req.Target, "not_implemented"))
	}
	if !GrantPermits(req.CheckID, req.GrantedActivities) || len(req.GrantPorts) == 0 || len(req.GrantPorts) > 1024 {
		return no(errorOut(req.CheckID, req.Target, "grant_activity_denied"))
	}
	scanTarget := req.Target
	if req.ScanTarget != "" {
		scanTarget = req.ScanTarget
	}
	if sandbox.ValidateDataArg(req.Target) != nil || sandbox.ValidateDataArg(scanTarget) != nil {
		return no(errorOut(req.CheckID, req.Target, "invalid_target"))
	}
	if reason := unreviewed[req.CheckID]; reason != "" {
		return skipped(reason)
	}
	flags := commandLines[req.CheckID]
	if flags == nil {
		return no(errorOut(req.CheckID, req.Target, "refused"))
	}
	entry, hostPath, status := findVerifiedActiveBinary(sp.tool, req.BinSearchDirs)
	if status != "enabled" {
		return skipped(status)
	}
	return sandbox.Spec{
		CheckID:          req.CheckID,
		Entry:            entry,
		HostPath:         hostPath,
		Flags:            flags(req.GrantPorts),
		DataArgs:         []string{scanTarget},
		EgressSocket:     req.EgressSocket,
		EgressCapability: EgressCapabilityFor(req.CheckID),
	}, Output{}, true
}

// Run enforces grant activity permission, verifies active binary manifest entry,
// constructs closed arguments from Snapshot ports/targets, and parses bounded native output.
func Run(ctx context.Context, req Request) Output {
	spec, out, ready := prepare(req)
	if !ready {
		return out
	}
	if req.Runner == nil || req.EgressSocket == "" {
		return errorOut(req.CheckID, req.Target, "refused")
	}
	tool := specByCheck[req.CheckID].tool
	res, err := req.Runner.Run(ctx, spec)
	if err != nil {
		if errors.Is(err, sandbox.ErrCanary) {
			return Output{Check: findings.Check{ID: req.CheckID, Version: "1", Target: req.Target, State: findings.Skipped, Reason: "sandbox_canary_failed"}}
		}
		if errors.Is(err, sandbox.ErrOutputLimit) {
			return partialOut(req.CheckID, req.Target, req.AssetKind, tool, "scanner_limit_reached")
		}
		if ctx.Err() != nil {
			return errorOut(req.CheckID, req.Target, "timeout")
		}
		return errorOut(req.CheckID, req.Target, "failed")
	}
	if res.ExitCode != 0 {
		return errorOut(req.CheckID, req.Target, "failed")
	}
	return parseOutput(req.CheckID, tool, req.Target, req.AssetKind, req.ResolvedIPs, res.Stdout, req.GrantPorts)
}

func findVerifiedActiveBinary(tool string, searchDirs []string) (sandbox.Entry, string, string) {
	m, err := sandbox.EmbeddedManifest()
	if err != nil {
		return sandbox.Entry{}, "", "binary_unavailable"
	}
	return sandbox.LookupVerifiedBinary(m, tool, "active", searchDirs)
}

type parsedRecord struct {
	Key      string
	Severity string
	Title    string
}

// ParseOutput decodes bounded native output formats (`nmap` XML, `nuclei` JSONL, `zap` JSON).
func ParseOutput(checkID, tool, target, assetKind string, raw []byte, now time.Time) Output {
	_ = now
	return parseOutput(checkID, tool, target, assetKind, nil, raw, nil)
}

func parseOutput(checkID, tool, target, assetKind string, resolvedIPs []string, raw []byte, grantPorts []uint16) Output {
	if assetKind == "" {
		assetKind = "domain"
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errorOut(checkID, target, "failed") // silence does not show that anything was scanned
	}

	var (
		records []parsedRecord
		perr    error
	)
	switch checkID {
	case "active.port-scan", "active.service-detection":
		records, perr = parseNmapXML(checkID, trimmed, grantPorts)
	case "active.vuln-check":
		records, perr = parseNucleiJSONL(trimmed)
	case "active.web-passive":
		records, perr = parseZAPJSON(trimmed)
	default:
		return errorOut(checkID, target, "not_implemented")
	}
	if perr != nil {
		return errorOut(checkID, target, "failed")
	}
	if len(records) == 0 {
		return passOut(checkID, target, tool)
	}

	var finds []findings.Finding
	for _, rec := range records {
		if len(finds) >= findings.MaxFindingsPerCheck {
			return partialOut(checkID, target, assetKind, tool, "scanner_limit_reached")
		}
		sev := normalizeSeverity(rec.Severity)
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

func parseNmapXML(checkID string, raw []byte, grantPorts []uint16) ([]parsedRecord, error) {
	// Reject DTD / external entity declarations upfront to prevent XXE/billion-laughs.
	if bytes.Contains(raw, []byte("<!DOCTYPE")) || bytes.Contains(raw, []byte("<!ENTITY")) {
		return nil, errors.New("xml declarations refused")
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Entity = map[string]string{}
	var doc struct {
		XMLName xml.Name `xml:"nmaprun"`
		Hosts   []struct {
			Ports []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   int    `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string `xml:"name,attr"`
					Product string `xml:"product,attr"`
					Version string `xml:"version,attr"`
				} `xml:"service"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing xml tokens")
	}
	var out []parsedRecord
	for _, h := range doc.Hosts {
		for _, p := range h.Ports {
			if p.State.State != "open" || p.PortID <= 0 || p.PortID > 65535 {
				continue
			}
			if len(grantPorts) > 0 && !slices.Contains(grantPorts, uint16(p.PortID)) {
				return nil, errors.New("ungranted port observed")
			}
			proto := p.Protocol
			if proto == "" {
				proto = "tcp"
			}
			key := proto + ":" + strconv.Itoa(p.PortID)
			title := "Open port " + strconv.Itoa(p.PortID) + "/" + proto
			if checkID == "active.service-detection" && p.Service.Name != "" {
				key = "service:" + strconv.Itoa(p.PortID) + ":" + p.Service.Name
				title = "Detected service " + p.Service.Name + " on port " + strconv.Itoa(p.PortID) + "/" + proto
				if p.Service.Product != "" {
					title += " (" + strings.TrimSpace(p.Service.Product+" "+p.Service.Version) + ")"
				}
			}
			out = append(out, parsedRecord{Key: key, Severity: "info", Title: title})
		}
	}
	return out, nil
}

func parseNucleiJSONL(raw []byte) ([]parsedRecord, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var out []parsedRecord
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var item struct {
			TemplateID string `json:"template-id"`
			Matcher    string `json:"matcher-name,omitempty"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		dec := json.NewDecoder(strings.NewReader(line))
		if err := dec.Decode(&item); err != nil || item.TemplateID == "" || item.Info.Name == "" || dec.More() {
			return nil, errors.New("malformed nuclei jsonl")
		}
		key := "nuclei:" + item.TemplateID
		if item.Matcher != "" {
			key += ":" + item.Matcher
		}
		out = append(out, parsedRecord{
			Key:      key,
			Severity: item.Info.Severity,
			Title:    item.Info.Name,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseZAPJSON(raw []byte) ([]parsedRecord, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var doc struct {
		Site []struct {
			Alerts []struct {
				PluginID string `json:"pluginid"`
				Alert    string `json:"alert"`
				RiskDesc string `json:"riskdesc"`
			} `json:"alerts"`
		} `json:"site"`
	}
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return nil, errors.New("malformed zap json")
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("trailing zap json")
	}
	var out []parsedRecord
	for _, s := range doc.Site {
		for _, a := range s.Alerts {
			if a.PluginID == "" || a.Alert == "" {
				continue
			}
			sev := "info"
			if fields := strings.Fields(a.RiskDesc); len(fields) > 0 {
				sev = normalizeSeverity(fields[0])
			}
			out = append(out, parsedRecord{
				Key:      "zap:" + a.PluginID,
				Severity: sev,
				Title:    a.Alert,
			})
		}
	}
	return out, nil
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(s))
	case "informational":
		return "info"
	default:
		return "info"
	}
}

func passOut(checkID, target, tool string) Output {
	return Output{Check: findings.Check{
		ID: checkID, Version: "1", Target: target, State: findings.Pass,
		Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
		Observations: []findings.Observation{{ID: "sandbox:" + tool, Status: findings.Observed}},
	}}
}

func partialOut(checkID, target, assetKind, tool, reason string) Output {
	if assetKind == "" {
		assetKind = "domain"
		if _, err := netip.ParsePrefix(target); err == nil {
			assetKind = "cidr"
		}
	}
	var finds []findings.Finding
	if f, err := findings.New(findings.Input{
		CheckID: checkID, CheckVersion: "1", Key: reason, State: findings.Warning,
		Asset:    findings.Asset{Kind: assetKind, Name: target},
		Severity: "info", Confidence: "high",
		Title:       "Active scan bounded (" + reason + ")",
		Impact:      "Active scanner output exceeded resource limit.",
		Remediation: findings.Remediation{General: "Narrow active scope or port range and retry."},
	}); err == nil {
		finds = []findings.Finding{f}
	}
	return Output{
		Check: findings.Check{
			ID: checkID, Version: "1", Target: target, State: findings.Warning, Reason: reason,
			Completeness: findings.Partial, EndpointCoverage: findings.Unverified,
			Observations: []findings.Observation{{ID: "sandbox:" + tool, Status: findings.Observed}},
		},
		Findings: finds,
	}
}

func errorOut(checkID, target, reason string) Output {
	return Output{Check: findings.Check{
		ID: checkID, Version: "1", Target: target, State: findings.Error, Reason: reason,
	}}
}
