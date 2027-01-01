package assessment

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/intelligence"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/store"
)

// PublishedSource is supplied by the guarded audit adapter after publication
// verification. ScopeSHA256 binds the immutable authorization plan.
type PublishedSource struct {
	ID, Kind, Target, ScopeSHA256, Isolation string
	Publication                              store.Result
}

// PreparedPolicy holds a bounded, locally loaded policy for the entire run.
type PreparedPolicy struct{ policy effectivePolicy }

func PreparePolicy(base, path string, now time.Time) (*PreparedPolicy, error) {
	p, err := loadPolicy(base, path, now)
	if err != nil {
		return nil, err
	}
	return &PreparedPolicy{policy: p}, nil
}

// ApplyPolicy evaluates all combined sources against the same policy snapshot.
func (p *PreparedPolicy) Apply(r *Result, now time.Time) {
	if p == nil || r == nil {
		return
	}
	entries, truncated := evidenceEntries(r.Sources)
	d := p.policy.decide(entries, r.Sources, r.Status != "complete" || truncated, now)
	r.Policy = &d
	var assets []intelligence.Asset
	var links []intelligence.Link
	for _, s := range r.Sources {
		assets = append(assets, s.inventory...)
		links = append(links, s.links...)
	}
	r.Intelligence = intelligence.BuildWithLinks(entries, assets, links)
	if truncated || r.Intelligence.Truncated {
		r.Status = "incomplete"
	}
}

// MergePublished combines verified audit publications with an optional local
// assessment. An offline policy is deliberately refused because it would not
// cover the live sources.
func MergePublished(planSHA string, local *Result, pubs []PublishedSource) (Result, error) {
	if !findingID.MatchString(planSHA) || len(pubs) == 0 || len(pubs) > maxSources {
		return Result{}, ErrManifest
	}
	r := Result{Version: 1, Profile: "unified", ManifestSHA256: planSHA, Status: "complete", Sources: []SourceResult{}}
	if local != nil {
		if local.Policy != nil || local.Comparison != nil {
			return Result{}, ErrManifest
		}
		r.Sources = append(r.Sources, local.Sources...)
		r.Status = local.Status
		b, _ := json.Marshal([]string{planSHA, local.ManifestSHA256})
		r.ManifestSHA256 = digest(b)
	}
	ids := map[string]bool{}
	for _, s := range r.Sources {
		ids[s.ID] = true
	}
	if len(r.Sources)+len(pubs) > maxSources {
		return Result{}, ErrManifest
	}
	for _, p := range pubs {
		if !identifier.MatchString(p.ID) || ids[p.ID] || !identifier.MatchString(p.Target) ||
			!findingID.MatchString(p.ScopeSHA256) || output.Redact(p.ID) != p.ID || output.Redact(p.Target) != p.Target {
			return Result{}, ErrManifest
		}
		ids[p.ID] = true
		s := SourceResult{ID: p.ID, Kind: p.Kind, Target: p.Target, ScopeSHA256: p.ScopeSHA256,
			Provenance: "verified_local_audit", Isolation: p.Isolation, Status: "incomplete"}
		pub := p.Publication
		if !pub.Published || pub.Report == nil || !findingID.MatchString(pub.Digest) {
			s.Reason = "publication_unverified"
		} else {
			report := pub.Report
			s.RunID = report.RunID
			s.PublicationSHA256 = pub.Digest
			s.SHA256 = pub.Digest
			valid := len(report.Checks) > 0
			for _, c := range report.Checks {
				if c.Target != p.Target {
					valid = false
				}
			}
			for _, f := range report.Findings {
				if f.Asset.Name != p.Target {
					valid = false
				}
			}
			if !valid {
				s.Reason = "publication_scope_mismatch"
			} else {
				s.Checks = report.Checks
				s.Findings = report.Findings
				s.Status = "complete"
				if report.Execution != "complete" {
					s.Status, s.Reason = "incomplete", "audit_incomplete"
				}
				for _, c := range s.Checks {
					if !c.Conclusive() {
						s.Status, s.Reason = "incomplete", "partial_checks"
					}
				}
				s.inventory = append(s.inventory, intelligence.Asset{Source: p.ID, Resource: p.Target, Kind: p.Kind, Evidence: "sha256:" + pub.Digest})
			}
		}
		if s.Status != "complete" {
			r.Status = "incomplete"
		}
		r.Sources = append(r.Sources, s)
	}
	slices.SortFunc(r.Sources, func(a, b SourceResult) int { return strings.Compare(a.ID, b.ID) })
	count := 0
	var assets []intelligence.Asset
	var links []intelligence.Link
	for i := range r.Sources {
		s := &r.Sources[i]
		n := len(s.Findings) + len(s.FileFindings)
		if n > maxFindings-count {
			// Do not silently discard evidence from a publication.
			return Result{}, ErrReport
		}
		count += n
		assets = append(assets, s.inventory...)
		links = append(links, s.links...)
	}
	entries, truncated := evidenceEntries(r.Sources)
	r.Intelligence = intelligence.BuildWithLinks(entries, assets, links)
	if truncated || r.Intelligence.Truncated {
		r.Status = "incomplete"
	}
	return r, nil
}
