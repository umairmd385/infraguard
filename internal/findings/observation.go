package findings

import (
	"regexp"
	"slices"
)

// The observation contract (docs/design/RESULT-CONTRACT.md). Everything here is a
// closed set or a bounded identifier: no remote text reaches a report through it.

// MaxObservations bounds the scope of one check.
const MaxObservations = 16

var (
	observationID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	reasonCode    = regexp.MustCompile(`^[a-z0-9_]{0,64}$`)
	gapReasons    = []string{"cancelled", "failed", "refused", "timeout", "unreported"}
	// which checks an approved sampling policy applies to
	samplingFor = map[string][]string{
		"first-address":        {"tls.protocols", "http.response"},
		"first-four-addresses": {"tls.certificate"},
	}
	observedReasons = []string{"no_zone_data_at_name"}
	// which checks may be not applicable for a reason; nil is any check
	applicability = map[string][]string{
		"asset_kind":                 nil,
		"no_https_listener_declared": {"tls.certificate", "tls.protocols", "http.response"},
		"no_dkim_selectors_declared": {"email.dkim"},
		"no_zone_data_at_name":       {"dns.zone"},
	}
)

// NotApplicableFor reports whether the check may be NOT_APPLICABLE for reason
// (ADR-0008). A missing record or a failed observation is never one.
func NotApplicableFor(checkID, reason string) bool {
	checks, listed := applicability[reason]
	return listed && (checks == nil || slices.Contains(checks, checkID))
}

// NeedsObservation reports whether the reason rests on something seen on the wire,
// and so on the guard's evidence, not on validated local input.
func NeedsObservation(reason string) bool { return slices.Contains(observedReasons, reason) }

// NABasis is the exact set of observations a reason that rests on one needs, for
// the check'"'"'s target; nil for a reason that rests on local input.
func NABasis(reason, target string) []string {
	if reason == "no_zone_data_at_name" {
		return []string{"dns:" + target + ":NS", "dns:" + target + ":SOA"}
	}
	return nil
}

// ValidReason reports whether a check's own reason is a code and not text.
func ValidReason(reason string) bool { return reasonCode.MatchString(reason) }

// SamplingApplies reports whether policy is approved for the check.
func SamplingApplies(policy, checkID string) bool {
	return slices.Contains(samplingFor[policy], checkID)
}

// EndpointCoverageFor is what a result may say about endpoints when the guard
// has not enumerated them all: it never says "all".
func EndpointCoverageFor(sampling string) string {
	if sampling != "" {
		return Sampled
	}
	return Unverified
}

// Verdict reports whether the state is one that has a completeness.
func Verdict(s State) bool { return s == Pass || s == Fail || s == Warning || s == Unknown }

// Conclusive is the one definition: a verdict other than UNKNOWN from a
// completed procedure.
func (c Check) Conclusive() bool { return conclusive(c.State) && c.Completeness == Complete }

// ValidObservations reports whether the observation metadata of a check is
// consistent with itself and with its state.
func (c Check) ValidObservations() bool {
	if !Verdict(c.State) {
		return c.Completeness == "" && c.Sampling == "" && c.EndpointCoverage == "" && len(c.Observations) == 0
	}
	untested := 0
	for _, o := range c.Observations {
		if o.Status == Untested {
			untested++
		}
	}
	switch c.EndpointCoverage {
	case Sampled:
		if c.Sampling == "" {
			return false
		}
	case Unverified:
		if c.Sampling != "" {
			return false
		}
	case AllEndpoints: // only a complete, unsampled procedure over a known population
		if c.Sampling != "" || untested > 0 || c.Completeness != Complete {
			return false
		}
	default:
		return false
	}
	if c.Completeness != Complete && c.Completeness != Partial || len(c.Observations) > MaxObservations ||
		c.Sampling != "" && !slices.Contains(samplingFor[c.Sampling], c.ID) {
		return false
	}
	seen := map[string]bool{}
	observed, gaps, reported := 0, 0, 0
	for _, o := range c.Observations {
		if !observationID.MatchString(o.ID) || seen[o.ID] {
			return false
		}
		seen[o.ID] = true
		switch {
		case o.Status == Observed && o.Reason == "":
			observed++
		case o.Status == Reported && o.Reason == "":
			reported++
		case o.Status == Incomplete && slices.Contains(gapReasons, o.Reason):
			gaps++
		case o.Status == Untested && o.Reason == "sampling" && c.Sampling != "":
		default:
			return false
		}
	}
	if c.Completeness == Complete {
		return observed > 0 && gaps == 0 && reported == 0
	}
	return c.State != Pass
}
