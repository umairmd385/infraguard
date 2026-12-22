package findings

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Limits of finding exceptions.
const (
	MaxExceptions        = 200
	MaxExceptionLifetime = 90 * 24 * time.Hour
	ExceptionWarnWindow  = 14 * 24 * time.Hour
)

// eligibleChecks are the check ID prefixes whose stable keys name one problem.
// Anything else (active.*, repo.*, passive.*) could cover a new one silently.
var eligibleChecks = []string{"aws.", "k8s.", "host.", "dns.", "email.", "tls.", "http."}

// bundledKeys are stable keys, without any "#" or ":" suffix, of findings that
// list several items: accepting one would silently accept items added later.
var bundledKeys = []string{
	"cookie-no-secure", "cookie-no-httponly", "cookie-no-samesite", "csp-unsafe",
	"disclosure-server-version", "disclosure-debug",
	"spf-broad-range", "mx-target-is-ip",
	"caa-unknown-critical", "soa-timers",
}

var exceptionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func bundledKey(key string) bool {
	key, _, _ = strings.Cut(key, "#")
	key, _, _ = strings.Cut(key, ":")
	return slices.Contains(bundledKeys, key)
}

// Exception is one approved acceptance of one finding.
type Exception struct {
	ID, Activity, Fingerprint, CheckID, AssetKind, Asset, StableKey, MaxSeverity string
	ApprovedBy, Reference, DocumentSHA256                                        string
	NotBefore, NotAfter                                                          time.Time
	Revoked                                                                      bool
}

// Acceptance marks a finding as covered by an exception.
type Acceptance struct {
	ExceptionID string `json:"exception_id"`
	NotAfter    string `json:"not_after"`
	ApprovedBy  string `json:"approved_by"`
	Reference   string `json:"reference"`
}

// ExceptionSet is the exceptions of one run; the zero value accepts nothing.
type ExceptionSet struct {
	byFingerprint map[string]Exception
	activity      string
	at            time.Time
}

// NewExceptionSet validates list for a run of activity started at at. One bad
// entry refuses the whole list.
func NewExceptionSet(list []Exception, activity string, at time.Time) (ExceptionSet, error) {
	if len(list) > MaxExceptions {
		return ExceptionSet{}, errors.New("more than 200 exceptions")
	}
	s := ExceptionSet{byFingerprint: make(map[string]Exception, len(list)), activity: activity, at: at}
	ids := make(map[string]bool, len(list))
	for _, e := range list {
		var problem string
		_, duplicate := s.byFingerprint[e.Fingerprint]
		switch {
		case !exceptionID.MatchString(e.ID):
			problem = "has an invalid id"
		case ids[e.ID]:
			problem = "repeats an id"
		case duplicate:
			problem = "repeats a fingerprint"
		case !slices.Contains(activities, e.Activity):
			problem = "has an unknown activity"
		case !slices.ContainsFunc(eligibleChecks, func(p string) bool { return strings.HasPrefix(e.CheckID, p) }):
			problem = "names a check that cannot be excepted"
		case bundledKey(e.StableKey):
			problem = "names a finding that covers a list of items, so it cannot be excepted"
		case e.Fingerprint != Fingerprint(e.CheckID, e.AssetKind, e.Asset, e.StableKey):
			problem = "has a fingerprint that does not match its check_id, asset_kind, asset and stable_key"
		case !slices.Contains(severities, e.MaxSeverity):
			problem = "has an unknown max_severity"
		case !e.NotAfter.After(e.NotBefore) || e.NotAfter.Sub(e.NotBefore) > MaxExceptionLifetime:
			problem = "must end after it starts and at most 90 days later"
		}
		if problem != "" {
			return ExceptionSet{}, errors.New("exception " + cut(clean(e.ID), maxShort) + " " + problem)
		}
		ids[e.ID] = true
		s.byFingerprint[e.Fingerprint] = e
	}
	return s, nil
}

// Accept returns f marked accepted if an exception covers it now. An acceptance
// already on f is never kept: only this set grants one.
func (s ExceptionSet) Accept(f Finding) Finding {
	f.Acceptance = nil
	e, ok := s.byFingerprint[f.Fingerprint]
	// severities is ordered most severe first.
	rank := slices.Index(severities, f.Severity)
	if !ok || e.Revoked || e.Activity != s.activity ||
		s.at.Before(e.NotBefore) || !s.at.Before(e.NotAfter) ||
		rank < 0 || rank < slices.Index(severities, e.MaxSeverity) {
		return f
	}
	f.Acceptance = &Acceptance{
		ExceptionID: e.ID,
		NotAfter:    e.NotAfter.UTC().Format(time.RFC3339),
		ApprovedBy:  cut(clean(e.ApprovedBy), maxShort),
		Reference:   cut(clean(e.Reference), maxShort),
	}
	return f
}

// Applied returns the exceptions that accepted something in found, by ID.
func (s ExceptionSet) Applied(found []Finding) []Exception {
	used := s.used(found)
	return slices.DeleteFunc(s.sorted(), func(e Exception) bool { return !used[e.ID] })
}

// Unused returns the IDs of the other exceptions, sorted.
func (s ExceptionSet) Unused(found []Finding) []string {
	used := s.used(found)
	var ids []string
	for _, e := range s.sorted() {
		if !used[e.ID] {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

// Warnings lists exceptions that are revoked, expired, not yet valid or about to
// expire.
func (s ExceptionSet) Warnings() []string {
	var out []string
	for _, e := range s.sorted() {
		id, end := cut(clean(e.ID), maxShort), e.NotAfter.UTC().Format(time.RFC3339)
		switch {
		case e.Revoked:
			out = append(out, "exception "+id+" is revoked")
		case !s.at.Before(e.NotAfter):
			out = append(out, "exception "+id+" expired "+end)
		case s.at.Before(e.NotBefore):
			out = append(out, "exception "+id+" is not valid until "+e.NotBefore.UTC().Format(time.RFC3339))
		case e.NotAfter.Sub(s.at) <= ExceptionWarnWindow:
			out = append(out, "exception "+id+" expires "+end)
		}
	}
	return out
}

func (s ExceptionSet) used(found []Finding) map[string]bool {
	used := map[string]bool{}
	for _, f := range found {
		if e, ok := s.byFingerprint[f.Fingerprint]; ok && f.Acceptance != nil && f.Acceptance.ExceptionID == e.ID {
			used[e.ID] = true
		}
	}
	return used
}

func (s ExceptionSet) sorted() []Exception {
	list := make([]Exception, 0, len(s.byFingerprint))
	for _, e := range s.byFingerprint {
		list = append(list, e)
	}
	slices.SortFunc(list, func(a, b Exception) int { return strings.Compare(a.ID, b.ID) })
	return list
}
