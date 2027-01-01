package assessment

import (
	"sort"
	"time"

	"github.com/umairmd385/infraguard/internal/store"
)

// LifecycleRecord is derived from retained, locally verified audit publications.
// FirstSeen is the earliest observation in the supplied history.
type LifecycleRecord struct {
	FindingID      string    `json:"finding_id"`
	Source         string    `json:"source"`
	State          string    `json:"state"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	EvidenceSHA256 string    `json:"evidence_sha256"`
}

type HistoricalPublication struct {
	Source      PublishedSource
	Publication store.Result
}

// ApplyHistory derives lifecycle states from verified, scope-matched local
// publications. The caller must validate historical authorization scope first.
// An absent finding resolves only after its own check is conclusive.
func ApplyHistory(r *Result, current []PublishedSource, history []HistoricalPublication) error {
	if len(history) > 4 {
		return ErrManifest
	}
	currentByID := map[string]PublishedSource{}
	for _, p := range current {
		currentByID[p.ID] = p
	}
	records := map[string]LifecycleRecord{}
	for _, h := range history {
		p, ok := currentByID[h.Source.ID]
		if !ok || p.ScopeSHA256 != h.Source.ScopeSHA256 || !h.Publication.Published ||
			h.Publication.Report == nil || !findingID.MatchString(h.Publication.Digest) ||
			h.Publication.Report.End.IsZero() {
			return ErrManifest
		}
		old := h.Source
		old.Publication = h.Publication
		previous, err := MergePublished(h.Publication.Digest, nil, []PublishedSource{old})
		if err != nil || previous.Status != "complete" {
			continue
		}
		at := h.Publication.Report.End
		for _, risk := range previous.Intelligence.Risks {
			if len(records) >= maxFindings {
				return ErrReport
			}
			rec, exists := records[risk.ID]
			if !exists || at.Before(rec.FirstSeen) {
				rec.FirstSeen = at
			}
			if !exists || at.After(rec.LastSeen) {
				rec.LastSeen = at
				rec.EvidenceSHA256 = h.Publication.Digest
			}
			rec.FindingID, rec.Source, rec.State = risk.ID, p.ID, "not_observed"
			records[risk.ID] = rec
		}
	}
	completeRules := map[string]map[string]bool{}
	for _, p := range current {
		if !p.Publication.Published || p.Publication.Report == nil || p.Publication.Report.Execution != "complete" {
			continue
		}
		rules := map[string]bool{}
		for _, c := range p.Publication.Report.Checks {
			if c.Target == p.Target && c.Conclusive() {
				rules[c.ID] = true
			}
		}
		completeRules[p.ID] = rules
	}
	// Resolve only findings whose exact source check was reassessed.
	for _, h := range history {
		if h.Publication.Report == nil {
			continue
		}
		old := h.Source
		old.Publication = h.Publication
		previous, err := MergePublished(h.Publication.Digest, nil, []PublishedSource{old})
		if err != nil || previous.Status != "complete" {
			continue
		}
		for _, risk := range previous.Intelligence.Risks {
			if completeRules[risk.Source][risk.Rule] {
				rec := records[risk.ID]
				rec.State = "resolved"
				records[risk.ID] = rec
			}
		}
	}
	for _, risk := range r.Intelligence.Risks {
		p, ok := currentByID[risk.Source]
		if !ok || !p.Publication.Published || p.Publication.Report == nil {
			continue
		}
		at := p.Publication.Report.End
		rec, exists := records[risk.ID]
		if !exists || at.Before(rec.FirstSeen) {
			rec.FirstSeen = at
		}
		rec.LastSeen, rec.EvidenceSHA256 = at, p.Publication.Digest
		rec.FindingID, rec.Source, rec.State = risk.ID, risk.Source, "open"
		if exists {
			rec.State = "reassessed"
		}
		if risk.Accepted {
			rec.State = "accepted"
		}
		records[risk.ID] = rec
	}
	if len(records) > maxFindings {
		return ErrReport
	}
	r.Lifecycle = make([]LifecycleRecord, 0, len(records))
	for _, rec := range records {
		r.Lifecycle = append(r.Lifecycle, rec)
	}
	sort.Slice(r.Lifecycle, func(i, j int) bool { return r.Lifecycle[i].FindingID < r.Lifecycle[j].FindingID })
	return nil
}
