package assessment

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/strictjson"
)

// Change describes a finding transition. An absent finding is resolved only
// when the same source and scope were assessed completely in both reports.
type Change struct {
	ID    string `json:"finding_id"`
	State string `json:"state"`
}
type Comparison struct {
	Version          int      `json:"version"`
	BaselineSHA256   string   `json:"baseline_sha256"`
	BaselineVerified bool     `json:"baseline_verified"`
	Changes          []Change `json:"changes"`
}

// CompareFile reads a bounded, unsigned presentation baseline. Comparison
// never changes policy decisions or authenticates historical evidence.
func CompareFile(path string, current Result) (*Comparison, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrManifest
	}
	raw, err := safefile.Read(absolute, maxReportBytes)
	if err != nil {
		return nil, ErrManifest
	}
	defer clear(raw)
	if !strictjson.ValidWithLimit(raw, 2000000) {
		return nil, ErrManifest
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var previous Result
	if d.Decode(&previous) != nil || d.Decode(new(any)) != io.EOF || previous.Version != 1 ||
		previous.Profile != current.Profile || len(previous.Sources) > maxSources ||
		len(previous.Intelligence.Risks) > maxFindings || previous.Intelligence.Version != 1 {
		return nil, ErrManifest
	}
	scopes := map[string]bool{}
	priorSources := map[string]SourceResult{}
	for _, s := range previous.Sources {
		if !identifier.MatchString(s.ID) || !findingID.MatchString(s.ScopeSHA256) {
			return nil, ErrManifest
		}
		if _, ok := priorSources[s.ID]; ok {
			return nil, ErrManifest
		}
		priorSources[s.ID] = s
	}
	for _, s := range current.Sources {
		p, ok := priorSources[s.ID]
		scopes[s.ID] = ok && p.Kind == s.Kind && p.Target == s.Target && p.ScopeSHA256 == s.ScopeSHA256 &&
			p.Status == "complete" && s.Status == "complete" && previous.Status == "complete" &&
			current.Status == "complete" && !previous.Intelligence.Truncated && !current.Intelligence.Truncated
	}
	old := map[string]string{}
	for _, r := range previous.Intelligence.Risks {
		if !findingID.MatchString(r.ID) || old[r.ID] != "" {
			return nil, ErrManifest
		}
		if _, ok := priorSources[r.Source]; !ok {
			return nil, ErrManifest
		}
		old[r.ID] = r.Source
	}
	result := &Comparison{Version: 1, BaselineSHA256: digest(raw), BaselineVerified: false, Changes: []Change{}}
	for _, r := range current.Intelligence.Risks {
		state := "new"
		if _, ok := old[r.ID]; ok {
			state = "persistent"
			delete(old, r.ID)
		}
		result.Changes = append(result.Changes, Change{r.ID, state})
	}
	for id, source := range old {
		state := "not_observed"
		if scopes[source] {
			state = "resolved"
		}
		result.Changes = append(result.Changes, Change{id, state})
	}
	slices.SortFunc(result.Changes, func(a, b Change) int { return strings.Compare(a.ID, b.ID) })
	return result, nil
}
