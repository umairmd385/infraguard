package assessment

import (
	"path/filepath"
	"time"
)

// PolicySummary describes validated policy settings without exposing approval
// metadata. Validation reads local files and does not assess any resources.
type PolicySummary struct {
	Version                   int      `json:"version"`
	Threshold                 string   `json:"threshold"`
	RequireComplete           bool     `json:"require_complete"`
	MinCompleteSourcesPercent int      `json:"min_complete_sources_percent"`
	ActiveExceptions          int      `json:"active_exceptions"`
	InactiveExceptions        int      `json:"inactive_exceptions"`
	Digests                   []string `json:"policy_sha256"`
}

func ValidatePolicy(path string, now time.Time) (PolicySummary, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return PolicySummary{}, ErrPolicy
	}
	p, err := loadPolicy(filepath.Dir(absolute), filepath.Base(absolute), now)
	if err != nil {
		return PolicySummary{}, ErrPolicy
	}
	s := PolicySummary{Version: 1, Threshold: p.threshold, RequireComplete: p.requireComplete,
		MinCompleteSourcesPercent: p.minComplete, Digests: p.digests}
	for _, e := range p.exceptions {
		if !e.Revoked && !now.Before(e.ApprovedAt) && now.Before(e.ExpiresAt) {
			s.ActiveExceptions++
		} else {
			s.InactiveExceptions++
		}
	}
	return s, nil
}
