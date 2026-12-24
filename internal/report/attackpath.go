package report

import (
	"cmp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
)

// AttackChain describes one multi-step exploitation path synthesized from
// correlated findings across external, secrets, cloud, Kubernetes, or host layers.
type AttackChain struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Layers      []string `json:"layers"`
	EvidenceIDs []string `json:"finding_ids"`
	// AcceptedIDs are the evidence findings covered by an exception.
	AcceptedIDs []string `json:"accepted_finding_ids,omitempty"`
	Summary     string   `json:"summary"`
	Remediation string   `json:"remediation"`
}

// Chokepoint highlights a single finding whose fix breaks one or more chains.
type Chokepoint struct {
	FindingID        string   `json:"finding_id"`
	Key              string   `json:"key"`
	Layer            string   `json:"layer"`
	Asset            string   `json:"asset"`
	Severity         string   `json:"severity"`
	Title            string   `json:"title"`
	Accepted         bool     `json:"accepted,omitempty"`
	ChainsBroken     int      `json:"chains_broken"`
	Remediation      string   `json:"remediation"`
	PlatformSpecific []string `json:"platform_specific,omitempty"`
}

// AttackPathAnalysis is the complete cross-layer attack-path report.
type AttackPathAnalysis struct {
	ReportsAnalyzed   int           `json:"reports_analyzed"`
	FindingsAnalyzed  int           `json:"findings_analyzed"`
	Chains            []AttackChain `json:"chains"`
	Chokepoints       []Chokepoint  `json:"chokepoints"`
	InjectionWarnings []string      `json:"injection_warnings,omitempty"`
}

func findingLayer(f findings.Finding) string {
	switch {
	case f.CheckID == "repo.secrets" || f.Asset.Kind == "repository":
		return "secrets"
	case strings.HasPrefix(f.CheckID, "aws.") || f.Asset.Kind == "aws_account":
		return "cloud"
	case strings.HasPrefix(f.CheckID, "k8s.") || f.Asset.Kind == "k8s_cluster":
		return "kubernetes"
	case strings.HasPrefix(f.CheckID, "host.") || f.Asset.Kind == "host":
		return "host"
	default:
		return "external"
	}
}

// AnalyzeAttackPaths correlates findings across one or more verified reports
// into multi-layer attack chains, remediation chokepoints, and untrusted
// prompt-injection warnings.
func AnalyzeAttackPaths(reports []findings.Report) AttackPathAnalysis {
	type item struct {
		layer string
		f     findings.Finding
	}
	var all []item
	index := map[string]int{} // finding ID -> position in all
	var warnings []string

	for _, rep := range reports {
		for _, f := range rep.Findings {
			if _, flagged := output.SanitizeUntrusted(f.Title); flagged {
				warnings = append(warnings, f.ID+" ("+f.Asset.Name+"): title flagged for prompt-injection pattern")
			}
			if _, flagged := output.SanitizeUntrusted(f.Key); flagged {
				warnings = append(warnings, f.ID+" ("+f.Asset.Name+"): key flagged for prompt-injection pattern")
			}
			i, seen := index[f.ID]
			switch {
			case !seen:
				index[f.ID] = len(all)
				all = append(all, item{layer: findingLayer(f), f: f})
			case all[i].f.Acceptance != nil && f.Acceptance == nil:
				// Reports disagree: the unaccepted copy wins.
				all[i] = item{layer: findingLayer(f), f: f}
			}
		}
	}

	var extExp, aiExp, imdsOrIAM, secLeaks, k8sPriv, k8sRBAC, k8sNet, hostSocket, hostWeak []findings.Finding
	byID := map[string]item{}
	for _, it := range all {
		byID[it.f.ID] = it
		k := it.f.Key
		switch {
		case it.layer == "external" && (it.f.CheckID == "http.response" || strings.HasPrefix(it.f.CheckID, "active.") || strings.HasPrefix(it.f.CheckID, "tls.")):
			extExp = append(extExp, it.f)
		case (strings.HasPrefix(k, "vpc-open-ai-port:") || strings.HasPrefix(k, "k8s-exposed-ai-service:")) && it.f.Severity != "low": // low: a group attached to nothing
			aiExp = append(aiExp, it.f)
		case strings.HasPrefix(k, "aws-ec2-imdsv1-enabled:") || strings.HasPrefix(k, "iam-escalation-path:") || strings.HasPrefix(k, "iam-wildcard-admin:") || k == "root-access-keys-present":
			imdsOrIAM = append(imdsOrIAM, it.f)
		case it.layer == "secrets":
			secLeaks = append(secLeaks, it.f)
		case strings.HasPrefix(k, "k8s-privileged-pod:") || strings.HasPrefix(k, "k8s-host-namespace-shared:") || strings.HasPrefix(k, "k8s-hostpath-mount:") || strings.HasPrefix(k, "k8s-sa-token-mounted:"):
			k8sPriv = append(k8sPriv, it.f)
		case strings.HasPrefix(k, "k8s-cluster-admin-binding:") || strings.HasPrefix(k, "k8s-rbac-wildcard:") || strings.HasPrefix(k, "k8s-rbac-secrets-access:"):
			k8sRBAC = append(k8sRBAC, it.f)
		case strings.HasPrefix(k, "k8s-default-allow-namespace:"):
			k8sNet = append(k8sNet, it.f)
		case k == "docker-unencrypted-tcp" || strings.HasPrefix(k, "docker-socket-mounted:") || k == "host-ssh-root-login":
			hostSocket = append(hostSocket, it.f)
		case k == "docker-no-new-privs-missing" || k == "host-ssh-password-auth" || strings.HasPrefix(k, "host-insecure-sysctl:"):
			hostWeak = append(hostWeak, it.f)
		}
	}

	collectIDs := func(groups ...[]findings.Finding) []string {
		var ids []string
		seen := map[string]bool{}
		for _, g := range groups {
			for _, f := range g {
				if !seen[f.ID] {
					seen[f.ID] = true
					ids = append(ids, f.ID)
				}
			}
		}
		slices.Sort(ids)
		return ids
	}

	var chains []AttackChain
	if len(extExp) > 0 && len(imdsOrIAM) > 0 {
		chains = append(chains, AttackChain{
			ID:          "chain.external-to-cloud-iam",
			Title:       "External Edge Exposure to Cloud Credential / IAM Escalation",
			Severity:    "critical",
			Layers:      []string{"external", "cloud"},
			EvidenceIDs: collectIDs(extExp, imdsOrIAM),
			Summary:     "Public edge or web/active findings paired with IMDSv1 or IAM escalation edges let an attacker pivot from SSRF/HTTP bugs to cloud role credentials.",
			Remediation: "Enforce IMDSv2 (HttpTokens required) and eliminate PassRole/wildcard IAM escalation edges alongside edge hardening.",
		})
	}
	// Only the exposure itself: what else is in the account or cluster does not
	// show a path from this port to it.
	if len(aiExp) > 0 {
		sev, layers := aiExp[0].Severity, []string{}
		for _, f := range aiExp {
			if severityRank[f.Severity] > severityRank[sev] {
				sev = f.Severity
			}
			if l := findingLayer(f); !slices.Contains(layers, l) {
				layers = append(layers, l)
			}
		}
		slices.Sort(layers)
		chains = append(chains, AttackChain{
			ID:          "chain.shadow-ai-abuse",
			Title:       "Port Commonly Used by AI or Vector Services Is Open or Declared",
			Severity:    sev,
			Layers:      layers,
			EvidenceIDs: collectIDs(aiExp),
			Summary:     "A security group permits internet traffic to, or a workload declares, a port that AI inference, notebook and vector database software commonly uses. Other software uses these ports too: InfraGuard did not check what is listening, whether it can be reached or whether it asks for authentication.",
			Remediation: "Find what listens there. Restrict who can reach it, and require authentication if it serves a model or data.",
		})
	}
	if len(secLeaks) > 0 && (len(imdsOrIAM) > 0 || len(k8sRBAC) > 0) {
		chains = append(chains, AttackChain{
			ID:          "chain.secrets-to-control-plane",
			Title:       "Leaked Repository Credentials to Cloud or Cluster Control Plane",
			Severity:    "critical",
			Layers:      []string{"secrets", "cloud", "kubernetes"},
			EvidenceIDs: collectIDs(secLeaks, imdsOrIAM, k8sRBAC),
			Summary:     "Repository secret findings combined with broad IAM or Kubernetes RBAC permissions accelerate automated credential replay into admin access.",
			Remediation: "Revoke leaked credentials immediately and restrict IAM/RBAC privileges before re-scanning.",
		})
	}
	if (len(k8sPriv) > 0 || len(k8sRBAC) > 0) && len(hostSocket) > 0 {
		chains = append(chains, AttackChain{
			ID:          "chain.k8s-to-host-takeover",
			Title:       "Kubernetes Workload Escape to Underlying Docker/Host Takeover",
			Severity:    "critical",
			Layers:      []string{"kubernetes", "host"},
			EvidenceIDs: collectIDs(k8sPriv, k8sRBAC, hostSocket),
			Summary:     "Privileged/hostPath pod configurations combined with mounted docker.sock or exposed SSH root access enable full cluster-node takeover.",
			Remediation: "Drop privileged/hostPath pod specs, remove docker.sock mounts, and disable SSH root/password login.",
		})
	}
	if len(extExp) > 0 && len(k8sNet) > 0 && (len(k8sPriv) > 0 || len(k8sRBAC) > 0) {
		sev := "high"
		if len(k8sRBAC) > 0 {
			sev = "critical"
		}
		chains = append(chains, AttackChain{
			ID:          "chain.external-to-k8s-pivot",
			Title:       "External Edge Exposure into Flat Kubernetes Network & Broad RBAC",
			Severity:    sev,
			Layers:      []string{"external", "kubernetes"},
			EvidenceIDs: collectIDs(extExp, k8sNet, k8sPriv, k8sRBAC),
			Summary:     "Public TLS/HTTP edge weaknesses combined with missing Kubernetes NetworkPolicies and broad RBAC/ServiceAccount tokens increase lateral pivot blast radius after ingress compromise.",
			Remediation: "Enforce modern TLS (>=1.2) and strict HTTP security headers at the edge, add default-deny NetworkPolicies per namespace, disable automountServiceAccountToken where unused, and remove wildcard RBAC.",
		})
	}
	if len(k8sPriv) > 0 && len(hostWeak) > 0 {
		chains = append(chains, AttackChain{
			ID:          "chain.k8s-escape-to-weak-host",
			Title:       "Privileged Kubernetes Workloads on Hardening-Deficient Host",
			Severity:    "high",
			Layers:      []string{"kubernetes", "host"},
			EvidenceIDs: collectIDs(k8sPriv, hostWeak),
			Summary:     "Privileged, hostPath, or host-namespace Kubernetes workloads paired with missing Docker no-new-privileges, permissive sysctl, or SSH password auth increase node escalation impact.",
			Remediation: "Constrain pod securityContext (non-privileged, non-root, drop hostPath), enforce Docker no-new-privileges, and harden host sysctl/SSH settings.",
		})
	}

	found := make(map[string]findings.Finding, len(all))
	for _, it := range all {
		found[it.f.ID] = it.f
	}
	// The chains so far rest on findings occurring together, which is not proof
	// of a path between them. The IRSA chains below match an actual role, and say
	// themselves whether its trust policy was checked.
	for i := range chains {
		if chains[i].ID == "chain.shadow-ai-abuse" {
			continue
		}
		chains[i].Title = "Possible: " + chains[i].Title
		chains[i].Summary += " InfraGuard has not checked that these findings are connected."
	}
	chains = append(chains, irsaChains(found, ssoAdminRoles(reports), roleTrust(reports))...)

	chainCount := map[string]int{}
	for i, c := range chains {
		for _, id := range c.EvidenceIDs {
			chainCount[id]++
			if byID[id].f.Acceptance != nil {
				chains[i].AcceptedIDs = append(chains[i].AcceptedIDs, id)
			}
		}
	}

	var chokepoints []Chokepoint
	for id, count := range chainCount {
		it := byID[id]
		safeTitle, _ := output.SanitizeUntrusted(it.f.Title)
		safeAsset, _ := output.SanitizeUntrusted(it.f.Asset.Name)
		chokepoints = append(chokepoints, Chokepoint{
			FindingID:        id,
			Key:              it.f.Key,
			Layer:            it.layer,
			Asset:            safeAsset,
			Severity:         it.f.Severity,
			Title:            safeTitle,
			Accepted:         it.f.Acceptance != nil,
			ChainsBroken:     count,
			Remediation:      it.f.Remediation.General,
			PlatformSpecific: slices.Clone(it.f.Remediation.PlatformSpecific),
		})
	}
	slices.SortFunc(chokepoints, func(a, b Chokepoint) int {
		// Live ones first: the text output of correlate shows only the top ten.
		if a.Accepted != b.Accepted {
			if a.Accepted {
				return 1
			}
			return -1
		}
		return cmp.Or(
			cmp.Compare(b.ChainsBroken, a.ChainsBroken),
			cmp.Compare(severityRank[b.Severity], severityRank[a.Severity]),
			cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.FindingID, b.FindingID),
		)
	})
	slices.Sort(warnings)
	warnings = slices.Compact(warnings) // one finding may be in several reports

	return AttackPathAnalysis{
		ReportsAnalyzed:   len(reports),
		FindingsAnalyzed:  len(all),
		Chains:            chains,
		Chokepoints:       chokepoints,
		InjectionWarnings: warnings,
	}
}
