// Package intelligence organizes evidence-backed findings without inferring
// exploitability or runtime network reachability.
package intelligence

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

const MaxEntries = 10000
const MaxAssets = 20000
const MaxLinks = 40000

// Asset is a declared resource with a reference to its input evidence.
type Asset struct {
	Source   string `json:"source"`
	Resource string `json:"resource"`
	Kind     string `json:"kind"`
	Evidence string `json:"evidence"`
}

// Link is a relationship explicitly declared by the supplied evidence.
type Link struct {
	Source, From, To, Relation, Evidence string
}

// Entry is a finding and the source that supports it.
type Entry struct {
	Source      string
	Resource    string
	Rule        string
	Key         string
	Severity    string
	Confidence  string
	Evidence    string
	Accepted    bool
	Criticality string
}

type Node struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
}
type Edge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
	Evidence string `json:"evidence"`
	Basis    string `json:"basis"`
}
type Contribution struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
}
type Mapping struct {
	Framework string `json:"framework"`
	Control   string `json:"control"`
	Rationale string `json:"rationale"`
}
type Risk struct {
	Source        string         `json:"source"`
	ID            string         `json:"id"`
	Rule          string         `json:"rule"`
	Resource      string         `json:"resource"`
	Severity      string         `json:"severity"`
	Score         int            `json:"score"`
	Contributions []Contribution `json:"contributions"`
	Evidence      string         `json:"evidence"`
	Accepted      bool           `json:"accepted"`
	Controls      []Mapping      `json:"controls,omitempty"`
}
type Result struct {
	Version   int     `json:"version"`
	Assets    []Asset `json:"assets"`
	Nodes     []Node  `json:"nodes"`
	Edges     []Edge  `json:"edges"`
	Risks     []Risk  `json:"risks"`
	Truncated bool    `json:"truncated"`
}

func id(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// FindingID is stable for the same source, resource, rule and finding key.
func FindingID(e Entry) string { return id("finding-v1", e.Source, e.Resource, e.Rule, e.Key) }

// Score uses a published additive scale. Acceptance remains visible.
func Score(e Entry) (int, []Contribution) {
	base := map[string]int{"critical": 80, "high": 60, "medium": 40, "low": 20, "info": 5}[e.Severity]
	confidence := map[string]int{"high": 10, "medium": 5, "low": 0}[e.Confidence]
	parts := []Contribution{{"severity", base}, {"confidence", confidence}}
	score := base + confidence
	criticality := map[string]int{"high": 10, "medium": 5, "low": 0}[e.Criticality]
	if e.Criticality != "" {
		parts = append(parts, Contribution{"declared_asset_criticality", criticality})
		score += criticality
	}
	if e.Accepted {
		deduction := min(20, score)
		parts = append(parts, Contribution{"accepted_risk", -deduction})
		score -= deduction
	}
	return max(0, score), parts
}

// Controls maps a small reviewed set of technical checks to related controls.
// A mapping is evidence for review, never a compliance determination.
func Controls(rule string) []Mapping {
	control, reason := "", ""
	switch rule {
	case "azure-storage-account-public-blob-access", "gcp-storage-bucket-public-access", "aws-rds-instance-public-access",
		"iac-tf-s3-public-block", "iac-tf-s3-public-acl":
		control, reason = "AC-3", "Declared access configuration supports access-control review."
	case "azure-storage-account-secure-transport":
		control, reason = "SC-8", "Transport configuration supports transmission protection review."
	case "aws-rds-instance-storage-encrypted", "azure-storage-account-encryption-enabled", "iac-tf-db-encryption":
		control, reason = "SC-28", "Storage encryption configuration supports protection at rest review."
	case "gcp-project-audit-logging", "azure-subscription-activity-logging", "aws-log-group-retention-configured":
		control, reason = "AU-12", "Logging configuration supports audit generation review."
	case "gcp-service-account-user-managed-keys", "azure-role-assignment-owner-without-justification":
		control, reason = "AC-6", "Identity configuration supports least privilege review."
	}
	if control == "" {
		return nil
	}
	return []Mapping{{"NIST SP 800-53 Rev. 5", control, reason}}
}

// Build creates a deterministic evidence graph and transparent risk ordering.
func Build(entries []Entry) Result {
	return BuildWithInventory(entries, nil)
}

// BuildWithInventory includes resources that produced no findings.
func BuildWithInventory(entries []Entry, assets []Asset) Result {
	return BuildWithLinks(entries, assets, nil)
}

func BuildWithLinks(entries []Entry, assets []Asset, declared []Link) Result {
	entries = slices.Clone(entries)
	slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(FindingID(a), FindingID(b)) })
	r := Result{Version: 1, Nodes: []Node{}, Edges: []Edge{}, Risks: []Risk{}}
	if len(entries) > MaxEntries {
		entries = entries[:MaxEntries]
		r.Truncated = true
	}
	nodes := map[string]bool{}
	seen := map[string]bool{}
	links := map[string]bool{}
	rulesPerResource := map[string]map[string]bool{}
	for _, e := range entries {
		key := id(e.Source, e.Resource)
		if rulesPerResource[key] == nil {
			rulesPerResource[key] = map[string]bool{}
		}
		rulesPerResource[key][e.Rule] = true
	}
	add := func(n Node) {
		if !nodes[n.ID] {
			nodes[n.ID] = true
			r.Nodes = append(r.Nodes, n)
		}
	}
	linkResource := func(source, resource, evidence string) (string, string) {
		s := id("source", source)
		rid := id("resource", source, resource)
		add(Node{s, "source", source})
		add(Node{rid, "resource", resource})
		if !links[rid] {
			links[rid] = true
			r.Edges = append(r.Edges, Edge{s, rid, "contains_declared_resource", evidence, "observed"})
		}
		return s, rid
	}
	assets = slices.Clone(assets)
	slices.SortFunc(assets, func(a, b Asset) int {
		return strings.Compare(id(a.Source, a.Resource), id(b.Source, b.Resource))
	})
	if len(assets) > MaxAssets {
		assets = assets[:MaxAssets]
		r.Truncated = true
	}
	r.Assets = assets
	for _, a := range assets {
		linkResource(a.Source, a.Resource, a.Evidence)
	}
	declared = slices.Clone(declared)
	slices.SortFunc(declared, func(a, b Link) int {
		return strings.Compare(id(a.Source, a.From, a.To, a.Relation), id(b.Source, b.From, b.To, b.Relation))
	})
	if len(declared) > MaxLinks {
		declared = declared[:MaxLinks]
		r.Truncated = true
	}
	for _, link := range declared {
		from, to := id("resource", link.Source, link.From), id("resource", link.Source, link.To)
		if !nodes[from] || !nodes[to] {
			r.Truncated = true
			continue
		}
		r.Edges = append(r.Edges, Edge{from, to, link.Relation, link.Evidence, "observed"})
	}
	for _, e := range entries {
		finding := FindingID(e)
		if seen[finding] {
			continue
		}
		seen[finding] = true
		_, resource := linkResource(e.Source, e.Resource, e.Evidence)
		add(Node{finding, "finding", e.Rule})
		r.Edges = append(r.Edges, Edge{resource, finding, "reports_finding", e.Evidence, "observed"})
		score, parts := Score(e)
		if len(rulesPerResource[id(e.Source, e.Resource)]) > 1 {
			bonus := min(5, 100-score)
			score += bonus
			parts = append(parts, Contribution{"co_occurring_findings", bonus})
		}
		r.Risks = append(r.Risks, Risk{e.Source, finding, e.Rule, e.Resource, e.Severity, score, parts, e.Evidence, e.Accepted, Controls(e.Rule)})
	}
	slices.SortFunc(r.Nodes, func(a, b Node) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(r.Edges, func(a, b Edge) int {
		if a.From != b.From {
			return strings.Compare(a.From, b.From)
		}
		return strings.Compare(a.To, b.To)
	})
	slices.SortFunc(r.Risks, func(a, b Risk) int {
		if a.Score != b.Score {
			return b.Score - a.Score
		}
		return strings.Compare(a.ID, b.ID)
	})
	return r
}
