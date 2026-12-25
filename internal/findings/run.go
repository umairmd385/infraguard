package findings

import (
	"errors"
	"slices"
)

// firstPerCheck is how many findings of each check and asset AddRun admits
// before any check gets more.
const firstPerCheck = 200

// AddRun adds the findings of a whole run, choosing what the limits keep: the
// first firstPerCheck of every check, then the rest, most severe first, so that
// one check cannot crowd out the others. Each check's findings must come most
// severe first. It reports whether a finding was refused as invalid.
func (c *Collector) AddRun(list []Finding) (invalid bool) {
	taken := map[string]int{}
	var first, rest []Finding
	unaccepted := 0
	for _, f := range list {
		// An accepted finding counts toward no limit, so it takes no place.
		if c.Exceptions.Accept(f).Acceptance == nil {
			check := f.CheckID + "\x00" + f.Asset.Name
			if taken[check] == firstPerCheck {
				rest = append(rest, f)
				continue
			}
			taken[check]++
			unaccepted++
		}
		first = append(first, f)
	}
	bySeverity := func(a, b Finding) int {
		return slices.Index(severities, a.Severity) - slices.Index(severities, b.Severity)
	}
	// So many checks that even their first findings do not all fit.
	if unaccepted > MaxFindings {
		slices.SortStableFunc(first, bySeverity)
	}
	slices.SortStableFunc(rest, bySeverity)
	for _, f := range append(first, rest...) {
		if err := c.Add(f); err != nil && !errors.Is(err, ErrOmitted) && !errors.Is(err, ErrDuplicate) {
			invalid = true
		}
	}
	return invalid
}
