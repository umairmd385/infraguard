package active

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

// Nuclei (active.vuln-check), experimental: it runs the pinned templates against
// one verified address, once for each granted HTTPS port.

const (
	// Nuclei reports a request made over a plain HTTP proxy under the target's
	// name, which the egress proxy refuses, and reports the refusal as a
	// non-match. These ports are therefore not scanned.
	httpPort, altHTTPPort = 80, 8080

	// startAllowance is what one run needs besides its requests.
	startAllowance = 3 * time.Second

	// Nuclei's words for a path it could not build because the URL has no name.
	unresolvedName = "stop execution due to unresolved variables"
)

// scanPlan is what one active.vuln-check will run.
type scanPlan struct {
	addr  netip.Addr // the only address requests go to
	name  string     // the name presented to it; empty for an address target
	ports []uint16   // HTTPS ports, each scanned once
	plain bool       // some granted ports are plain HTTP
}

// planScan says what can be scanned, or why nothing is.
func planScan(req Request) (scanPlan, findings.State, string) {
	var p scanPlan
	if prefix, err := netip.ParsePrefix(req.Target); err == nil {
		if !prefix.IsSingleIP() {
			return p, findings.Skipped, "range_not_supported"
		}
		p.addr = prefix.Addr()
	} else {
		addr, err := netip.ParseAddr(req.ScanTarget)
		if err != nil || addr.Zone() != "" {
			return p, findings.Error, "invalid_target"
		}
		p.addr, p.name = addr, req.Target
	}
	for _, port := range req.GrantPorts {
		if port == httpPort || port == altHTTPPort {
			p.plain = true
		} else {
			p.ports = append(p.ports, port)
		}
	}
	slices.Sort(p.ports)
	p.ports = slices.Compact(p.ports)
	if len(p.ports) == 0 {
		return p, findings.Skipped, "http_ports_not_scanned"
	}
	// Refused before any request: a scan that cannot end in time would only
	// load the target.
	if len(p.ports) > MaxPorts(req.Rate, req.Timeout) {
		return p, findings.Skipped, "rate_or_timeout_too_low"
	}
	return p, "", ""
}

// MaxPorts is how many ports of one target can be scanned at this request rate
// within this check timeout.
func MaxPorts(rate int, timeout time.Duration) int {
	if rate < 1 {
		return 0
	}
	each := time.Duration(requestsPerURL())*time.Second/time.Duration(rate) + startAllowance
	return int(max(0, min(timeout, sandbox.MaxTimeout)) / each)
}

// nucleiFlags is the whole command line but the URL, which follows -u. Nothing
// in it comes from configuration except the request rate.
func nucleiFlags(name string, rate int) []string {
	flags := []string{"-t", "/input", "-pt", "http", "-duc", "-ni", "-dr", "-dut", "-nh", "-pi", "-p", sandbox.ProxyPlaceholder,
		"-jsonl", "-ms", "-omit-raw", "-omit-template", "-nc", "-c", "1", "-bs", "1", "-pc", "1", "-retries", "0",
		"-stats", "-sj", "-nmhe", "-H", "User-Agent: InfraGuard", "-rl", strconv.Itoa(rate)}
	if name != "" {
		flags = append(flags, "-sni", name, "-H", "Host: "+name)
	}
	return append(flags, "-u")
}

// portScan is what one run of Nuclei showed about one URL.
type portScan struct {
	matches  map[string][]string // template id to the matched paths
	assessed int                 // templates with a result that is not a failure
	complete bool                // every template ran every request, and none failed
}

var matchedPath = regexp.MustCompile(`^/[A-Za-z0-9._=?/-]{1,63}$`)

// parseNucleiRun reads the output of one run against url. An error means the
// output is not what was asked for and nothing in it is used.
func parseNucleiRun(url string, stdout, stderr []byte) (portScan, error) {
	res := portScan{matches: map[string][]string{}, complete: true}
	seen := map[string]bool{}
	for line := range bytes.Lines(stdout) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var item struct {
			TemplateID string `json:"template-id"`
			URL        string `json:"url"`
			MatchedAt  string `json:"matched-at"`
			Matched    *bool  `json:"matcher-status"`
			Error      string `json:"error"`
		}
		if err := json.Unmarshal(line, &item); err != nil {
			return portScan{}, errors.New("malformed nuclei jsonl")
		}
		pin, known := pinnedTemplates[item.TemplateID]
		if !known || item.URL != url || item.Matched == nil {
			return portScan{}, errors.New("unexpected nuclei result")
		}
		switch {
		case item.Error == "" || pin.needsName && item.Error == unresolvedName:
			if !seen[item.TemplateID] {
				res.assessed++
			}
			seen[item.TemplateID] = true
		default:
			res.complete = false
		}
		if *item.Matched {
			paths := res.matches[item.TemplateID]
			if path, ok := strings.CutPrefix(item.MatchedAt, url); ok && matchedPath.MatchString(path) && !slices.Contains(paths, path) {
				paths = append(paths, path)
				slices.Sort(paths)
			}
			res.matches[item.TemplateID] = paths
		}
	}
	floor := requestsPerURL()
	for id := range res.matches {
		if pin := pinnedTemplates[id]; pin.stops {
			floor -= pin.requests - 1
		}
	}
	if len(seen) != len(pinnedTemplates) || !allRequestsAnswered(stderr, floor) {
		res.complete = false
	}
	return res, nil
}

// allRequestsAnswered reads Nuclei's last statistics line. A result line shows
// only the last failure of its template, and a later success hides an earlier
// one; this counts them all. floor is the fewest requests a whole scan sends.
func allRequestsAnswered(stderr []byte, floor int) bool {
	var last map[string]string
	for line := range bytes.Lines(stderr) {
		var stats map[string]string
		if json.Unmarshal(bytes.TrimSpace(line), &stats) == nil && stats["requests"] != "" {
			last = stats
		}
	}
	sent, err := strconv.Atoi(last["requests"])
	return err == nil && last["errors"] == "0" && last["templates"] == strconv.Itoa(len(pinnedTemplates)) &&
		last["total"] == strconv.Itoa(requestsPerURL()) && sent >= floor
}

func runNuclei(ctx context.Context, req Request, spec sandbox.Spec, plan scanPlan) Output {
	dir, remove, err := writeTemplates()
	if err != nil {
		return errorOut(req.CheckID, req.Target, "failed")
	}
	defer remove()
	spec.InputDir = dir
	spec.Timeout = min(req.Timeout, sandbox.MaxTimeout)

	var (
		finds    []findings.Finding
		assessed int
		gap      string // why some port was not fully assessed
	)
	kind := "domain"
	if plan.name == "" {
		kind = "cidr"
	}
	for _, port := range plan.ports {
		url := "https://" + netip.AddrPortFrom(plan.addr, port).String()
		spec.DataArgs = []string{url}
		res, err := req.Runner.Run(ctx, spec)
		switch {
		case errors.Is(err, sandbox.ErrCanary):
			return Output{Check: findings.Check{ID: req.CheckID, Version: "1", Target: req.Target, State: findings.Skipped, Reason: "sandbox_canary_failed"}}
		case errors.Is(err, sandbox.ErrOutputLimit):
			gap = "scanner_limit_reached"
			continue
		case err != nil && ctx.Err() != nil:
			gap = "timeout"
			continue
		case err != nil || res.ExitCode != 0:
			gap = "failed"
			continue
		}
		scan, err := parseNucleiRun(url, res.Stdout, res.Stderr)
		if err != nil {
			gap = "failed"
			continue
		}
		assessed += scan.assessed
		if !scan.complete {
			gap = "scan_incomplete"
		}
		ids := make([]string, 0, len(scan.matches))
		for id := range scan.matches {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			pin, number := pinnedTemplates[id], strconv.Itoa(int(port))
			title := pin.name + " (port " + number + ")"
			if paths := scan.matches[id]; len(paths) > 0 {
				title += ": " + strings.Join(paths, ", ")
			}
			if len(title) > 200 {
				title = title[:197] + "..."
			}
			f, err := findings.New(findings.Input{
				CheckID: req.CheckID, CheckVersion: "1", Key: "nuclei:" + number + ":" + id, State: findings.Warning,
				Asset:    findings.Asset{Kind: kind, Name: req.Target, ResolvedIPs: []string{plan.addr.String()}},
				Severity: normalizeSeverity(pin.severity), Confidence: "medium", Title: title,
				Impact:       "A reviewed Nuclei template matched what this port serves.",
				Verification: "Re-run the authorized active check after verifying intended exposure.",
				Remediation:  findings.Remediation{General: "Remove the file or endpoint from the server, or restrict who can reach it."},
			})
			if err != nil {
				return errorOut(req.CheckID, req.Target, "failed")
			}
			finds = append(finds, f)
		}
	}

	check := findings.Check{ID: req.CheckID, Version: "1", Target: req.Target,
		Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
		Observations: []findings.Observation{
			{ID: "sandbox:nuclei", Status: findings.Observed},
			{ID: "nuclei-templates:sha256:" + templateSetDigest(), Status: findings.Observed},
		}}
	switch {
	case gap != "":
		check.Reason = gap
		check.Observations = append(check.Observations, findings.Observation{ID: "nuclei:https", Status: findings.Incomplete, Reason: "unreported"})
	case plan.plain:
		check.Reason = "http_ports_not_scanned"
	}
	if plan.plain {
		check.Observations = append(check.Observations, findings.Observation{ID: "nuclei:http", Status: findings.Incomplete, Reason: "refused"})
	}
	if check.Reason != "" {
		check.Completeness = findings.Partial
	}
	switch {
	case len(finds) > 0:
		check.State = findings.Warning
	case gap == "":
		check.State = findings.Pass
		if plan.plain {
			check.State = findings.Unknown
		}
	case assessed > 0:
		check.State = findings.Unknown
	default:
		if gap == "scan_incomplete" {
			gap = "failed"
		}
		return errorOut(req.CheckID, req.Target, gap)
	}
	return Output{Check: check, Findings: finds}
}
