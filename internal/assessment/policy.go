package assessment

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"time"

	"github.com/umairmd385/infraguard/internal/intelligence"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/strictjson"
)

var ErrPolicy = errors.New("invalid assessment policy")
var findingID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var severity = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Policy extends a workspace-relative policy. Explicit child values override
// parent values. Exceptions apply to one stable finding ID and expire.
type Policy struct {
	Version                   int               `json:"version"`
	Extends                   string            `json:"extends,omitempty"`
	Threshold                 string            `json:"threshold,omitempty"`
	RequireComplete           *bool             `json:"require_complete,omitempty"`
	Exceptions                []Exception       `json:"exceptions,omitempty"`
	MinCompleteSourcesPercent *int              `json:"min_complete_sources_percent,omitempty"`
	Criticality               map[string]string `json:"criticality,omitempty"`
	Organization              string            `json:"organization,omitempty"`
	Project                   string            `json:"project,omitempty"`
}
type Exception struct {
	FindingID  string    `json:"finding_id"`
	Approval   string    `json:"approval"`
	ApprovedAt time.Time `json:"approved_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Revoked    bool      `json:"revoked,omitempty"`
}
type effectivePolicy struct {
	threshold             string
	requireComplete       bool
	exceptions            map[string]Exception
	digests               []string
	minComplete           int
	criticality           map[string]string
	organization, project string
}
type Decision struct {
	Version                int      `json:"version"`
	Threshold              string   `json:"threshold"`
	RequireComplete        bool     `json:"require_complete"`
	PolicyDigests          []string `json:"policy_sha256"`
	Violations             []string `json:"violations"`
	Accepted               []string `json:"accepted"`
	Incomplete             bool     `json:"incomplete"`
	CompleteSourcesPercent int      `json:"complete_sources_percent"`
	CoverageMet            bool     `json:"coverage_met"`
	Blocked                bool     `json:"blocked"`
	Organization           string   `json:"organization,omitempty"`
	Project                string   `json:"project,omitempty"`
}

func loadPolicy(base, path string, now time.Time) (effectivePolicy, error) {
	p := effectivePolicy{threshold: "high", requireComplete: true, exceptions: map[string]Exception{}, minComplete: 100, criticality: map[string]string{}}
	visiting := map[string]bool{}
	var read func(string, int) error
	read = func(path string, depth int) error {
		if depth > 4 || !local(path) || visiting[path] {
			return ErrPolicy
		}
		visiting[path] = true
		raw, err := safefile.Read(filepath.Join(base, path), 64<<10)
		if err != nil {
			return ErrPolicy
		}
		defer clear(raw)
		if !strictjson.Valid(raw) {
			return ErrPolicy
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var doc Policy
		if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF || doc.Version != 1 ||
			len(doc.Exceptions) > 200 || len(doc.Criticality) > 200 || doc.Threshold != "" && !validSeverity(doc.Threshold) ||
			doc.MinCompleteSourcesPercent != nil && (*doc.MinCompleteSourcesPercent < 0 || *doc.MinCompleteSourcesPercent > 100) ||
			doc.Organization != "" && !identifier.MatchString(doc.Organization) || doc.Project != "" && !identifier.MatchString(doc.Project) {
			return ErrPolicy
		}
		if doc.Extends != "" {
			if err := read(doc.Extends, depth+1); err != nil {
				return err
			}
		}
		if doc.Threshold != "" {
			p.threshold = doc.Threshold
		}
		if doc.RequireComplete != nil {
			p.requireComplete = *doc.RequireComplete
		}
		if doc.MinCompleteSourcesPercent != nil {
			p.minComplete = *doc.MinCompleteSourcesPercent
		}
		if doc.Organization != "" {
			p.organization = doc.Organization
		}
		if doc.Project != "" {
			p.project = doc.Project
		}
		for source, value := range doc.Criticality {
			if !identifier.MatchString(source) || value != "high" && value != "medium" && value != "low" {
				return ErrPolicy
			}
			p.criticality[source] = value
		}
		seen := map[string]bool{}
		for _, e := range doc.Exceptions {
			if !findingID.MatchString(e.FindingID) || !identifier.MatchString(e.Approval) ||
				seen[e.FindingID] || e.ApprovedAt.IsZero() || !e.ExpiresAt.After(e.ApprovedAt) ||
				e.ExpiresAt.Sub(e.ApprovedAt) > 90*24*time.Hour || e.ApprovedAt.After(now) {
				return ErrPolicy
			}
			seen[e.FindingID] = true
			p.exceptions[e.FindingID] = e
		}
		p.digests = append(p.digests, digest(raw))
		return nil
	}
	if err := read(path, 0); err != nil {
		return effectivePolicy{}, err
	}
	return p, nil
}

func validSeverity(s string) bool { _, ok := severity[s]; return ok }

func (p effectivePolicy) decide(entries []intelligence.Entry, sources []SourceResult, incomplete bool, now time.Time) Decision {
	d := Decision{Version: 1, Threshold: p.threshold, RequireComplete: p.requireComplete, PolicyDigests: p.digests,
		Violations: []string{}, Accepted: []string{}, Incomplete: incomplete}
	complete := 0
	for _, s := range sources {
		if s.Status == "complete" {
			complete++
		}
	}
	if len(sources) > 0 {
		d.CompleteSourcesPercent = 100 * complete / len(sources)
	}
	d.CoverageMet = len(sources) > 0 && d.CompleteSourcesPercent >= p.minComplete
	d.Organization, d.Project = p.organization, p.project
	for i := range entries {
		e := &entries[i]
		e.Criticality = p.criticality[e.Source]
		id := intelligence.FindingID(*e)
		if x, ok := p.exceptions[id]; ok && !x.Revoked && !now.Before(x.ApprovedAt) && now.Before(x.ExpiresAt) {
			e.Accepted = true
			d.Accepted = append(d.Accepted, id)
			continue
		}
		if !validSeverity(e.Severity) || severity[e.Severity] >= severity[p.threshold] {
			d.Violations = append(d.Violations, id)
		}
	}
	d.Blocked = len(d.Violations) > 0 || !d.CoverageMet || p.requireComplete && incomplete
	return d
}
