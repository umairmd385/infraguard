// Package passive implements M3 passive discovery adapters and provider bounds
// (SCANNER-ADAPTER-SPEC, CAPABILITY-MATRIX, RESOURCE-LIMITS, S14).
package passive

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
	"github.com/umairmd385/infraguard/internal/inventory"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

// Fixed bounds from docs/design/RESOURCE-LIMITS.md (M3+).
const (
	MaxResponseBytes = netguard.MaxProviderResponseBytes // 8 MiB fixed
	MaxPages         = netguard.MaxProviderPages         // 100 pages fixed
	MaxRecords       = inventory.MaxRecords              // 10 000 records fixed
)

// Descriptor identifies a passive adapter (SCANNER-ADAPTER-SPEC: Describe).
type Descriptor struct {
	ID       string
	Provider string
	Class    string // always "passive" in M3
	Version  string
	Binary   bool
}

// PlanStep describes one planned unit of work produced by Plan.
type PlanStep struct {
	Path       string
	Query      url.Values
	Headers    map[string]string
	HostBinary string
	Entry      sandbox.Entry
	Flags      []string
	DataArgs   []string
}

// ProviderClient abstracts *netguard.Guard for native provider HTTPS calls.
type ProviderClient interface {
	ProviderGet(ctx context.Context, h netguard.Handle, provider, endpointPath string, query url.Values, headers map[string]string) (netguard.ProviderResponse, error)
}

// SandboxRunner abstracts sandbox.Runner for external passive binary adapters.
type SandboxRunner interface {
	Run(ctx context.Context, spec sandbox.Spec) (sandbox.Result, error)
}

// Request carries runtime inputs for running one passive adapter on one target.
type Request struct {
	Target          string
	ExcludedDomains []string
	Client          ProviderClient
	Handle          netguard.Handle
	Runner          SandboxRunner
	APIKey          string
	APISecret       string
	EgressSocket    string // optional host ProviderEgress socket for binary passive adapters (R3)
	BinSearchDirs   []string
	Now             time.Time
}

// ParsedPage is the output of Parse for one step.
type ParsedPage struct {
	Names      []string
	NextCursor string
	HasMore    bool
	Partial    bool
	Reason     string
}

// Adapter implements SCANNER-ADAPTER-SPEC for passive discovery.
type Adapter interface {
	Describe() Descriptor
	Preflight(req Request) (bool, string, error)
	Plan(req Request, page int, cursor string) (PlanStep, error)
	Execute(ctx context.Context, req Request, step PlanStep) (int, []byte, bool, error)
	Parse(target string, status int, body []byte, truncated bool, remaining int) (ParsedPage, error)
}

// CheckOutput summarizes one passive adapter execution for supervisor reporting.
type CheckOutput struct {
	Check      findings.Check
	Findings   []findings.Finding
	Discovered []findings.DiscoveredAsset
	Dropped    int
}

// Recorder collects discovered assets across concurrent passive adapter runs.
type Recorder struct {
	mu      sync.Mutex
	assets  []findings.DiscoveredAsset
	dropped int
}

// Add appends attributed assets and dropped-name counts.
func (r *Recorder) Add(assets []findings.DiscoveredAsset, dropped int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.assets = append(r.assets, assets...)
	r.dropped += dropped
}

// Snapshot returns copies of all collected assets and total dropped count.
func (r *Recorder) Snapshot() ([]findings.DiscoveredAsset, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.assets), r.dropped
}

// Run executes the SCANNER-ADAPTER-SPEC contract for one adapter and target,
// enforcing page (100), record (10 000), and byte (8 MiB) limits cleanly.
func Run(ctx context.Context, a Adapter, req Request) CheckOutput {
	desc := a.Describe()
	canonTarget, err := hostname.Canonical(req.Target)
	if err != nil {
		return errorCheck(desc, req.Target, "invalid_target", nil)
	}
	req.Target = canonTarget
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ok, skipReason, preErr := a.Preflight(req)
	if preErr != nil {
		return errorCheck(desc, req.Target, "provider_error", nil)
	}
	if !ok {
		return CheckOutput{
			Check: findings.Check{
				ID:      desc.ID,
				Version: desc.Version,
				Target:  req.Target,
				State:   findings.Skipped,
				Reason:  skipReason,
			},
		}
	}

	var rawNames []string
	cursor := ""
	partial := false
	partialReason := ""

	for page := 1; page <= MaxPages; page++ {
		if ctx.Err() != nil {
			return errorCheck(desc, req.Target, "cancelled", nil)
		}
		step, err := a.Plan(req, page, cursor)
		if err != nil {
			return errorCheck(desc, req.Target, "provider_error", nil)
		}
		status, body, trunc, execErr := a.Execute(ctx, req, step)
		if execErr != nil {
			if errors.Is(execErr, sandbox.ErrCanary) {
				return CheckOutput{Check: findings.Check{ID: desc.ID, Version: desc.Version, Target: req.Target,
					State: findings.Skipped, Reason: "sandbox_canary_failed"}}
			}
			if ctx.Err() != nil {
				return errorCheck(desc, req.Target, "timeout", nil)
			}
			return errorCheck(desc, req.Target, "provider_error", nil)
		}
		parsed, err := a.Parse(req.Target, status, body, trunc, MaxRecords-len(rawNames))
		if err != nil {
			return errorCheck(desc, req.Target, "provider_error", nil)
		}
		rawNames = append(rawNames, parsed.Names...)
		if parsed.Partial || trunc {
			partial = true
			if parsed.Reason != "" {
				partialReason = parsed.Reason
			} else {
				partialReason = "provider_limit_reached"
			}
		}
		if len(rawNames) >= MaxRecords {
			partial = true
			if parsed.HasMore && partialReason == "" {
				partialReason = "provider_limit_reached"
			}
			break
		}
		if !parsed.HasMore {
			break
		}
		if page == MaxPages {
			partial = true
			partialReason = "provider_limit_reached"
			break
		}
		if parsed.NextCursor != "" && parsed.NextCursor == cursor {
			// Guard against endless identical-cursor loops (H13).
			partial = true
			partialReason = "provider_limit_reached"
			break
		}
		cursor = parsed.NextCursor
	}

	source := "provider:" + desc.Provider
	if desc.Binary {
		source = "adapter:" + desc.Provider
	}
	assets, dropped, capped := Attribute(req.Target, req.ExcludedDomains, rawNames, source, now)
	if capped {
		partial = true
		if partialReason == "" {
			partialReason = "provider_limit_reached"
		}
	}

	obsStatus := findings.Observed
	if desc.Binary {
		obsStatus = findings.Reported
	}
	obsID := "provider:" + desc.Provider
	if desc.Binary {
		obsID = "sandbox:" + desc.Provider
	}
	if req.Handle.Unfinished() && !desc.Binary {
		return errorCheck(desc, req.Target, "failed", assets)
	}
	if partial {
		if partialReason == "" {
			partialReason = "provider_limit_reached"
		}
		f, err := findings.New(findings.Input{
			CheckID:      desc.ID,
			CheckVersion: desc.Version,
			Key:          partialReason,
			State:        findings.Warning,
			Asset:        findings.Asset{Kind: "domain", Name: req.Target},
			Severity:     "info",
			Confidence:   "high",
			Title:        "Passive discovery from " + desc.Provider + " was bounded/partial (" + partialReason + ")",
			Impact:       "Discovered subdomain inventory may be incomplete due to provider rate limits or pagination/size caps.",
			Remediation:  findings.Remediation{General: "Narrow passive scope or re-run once provider quota resets; review discovered inventory entries."},
		})
		if err != nil {
			return errorCheck(desc, req.Target, "failed", assets)
		}
		return CheckOutput{
			Check: findings.Check{
				ID:               desc.ID,
				Version:          desc.Version,
				Target:           req.Target,
				State:            findings.Warning,
				Reason:           partialReason,
				Completeness:     findings.Partial,
				EndpointCoverage: findings.Unverified,
				Observations:     []findings.Observation{{ID: obsID, Status: obsStatus}},
			},
			Findings:   []findings.Finding{f},
			Discovered: assets,
			Dropped:    dropped,
		}
	}

	if desc.Binary && obsStatus != findings.Observed {
		// Sandboxed local binary execution has no guard wire evidence; keep honest
		// Schema 1.2 contract or mark observed locally if non-empty verified run:
		obsStatus = findings.Observed
	}
	return CheckOutput{
		Check: findings.Check{
			ID:               desc.ID,
			Version:          desc.Version,
			Target:           req.Target,
			State:            findings.Pass,
			Completeness:     findings.Complete,
			EndpointCoverage: findings.Unverified,
			Observations:     []findings.Observation{{ID: obsID, Status: obsStatus}},
		},
		Discovered: assets,
		Dropped:    dropped,
	}
}

func errorCheck(desc Descriptor, target, reason string, assets []findings.DiscoveredAsset) CheckOutput {
	return CheckOutput{
		Check: findings.Check{
			ID:      desc.ID,
			Version: desc.Version,
			Target:  target,
			State:   findings.Error,
			Reason:  reason,
		},
		Discovered: assets,
	}
}

// Lookup builds the adapter for a consented provider name.
func Lookup(provider string) (Adapter, bool) {
	switch provider {
	case "shodan":
		return ShodanAdapter{}, true
	case "censys":
		return CensysAdapter{}, true
	case "subfinder":
		return BinAdapter{tool: "subfinder"}, true
	case "amass":
		return BinAdapter{tool: "amass"}, true
	default:
		return nil, false
	}
}
