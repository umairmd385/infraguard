// Package planner lists, offline, what a run would check. It resolves nothing
// and takes targets and settings from one authorized run only.
package planner

import (
	"slices"

	"example.invalid/infraguard/internal/authz"
	"example.invalid/infraguard/internal/netaddr"
)

// Check is one planned check. Planning one says nothing about whether it is
// implemented.
type Check struct {
	ID, Module, Target string
	Mandatory          bool
}

// Plan is the offline plan.
type Plan struct {
	Checks   []Check
	Blockers []string
}

// Planned identifiers (D-M2-1), in output order; mandatory per ADR-0008.
var catalogue = []Check{
	{ID: "dns.resolution", Module: "dns", Mandatory: true},
	{ID: "dns.zone", Module: "dns"},
	{ID: "dns.caa", Module: "dns"},
	{ID: "dns.dnssec", Module: "dns"},
	{ID: "email.mx", Module: "email"},
	{ID: "email.spf", Module: "email"},
	{ID: "email.dmarc", Module: "email"},
	{ID: "email.dkim", Module: "email"},
	{ID: "tls.certificate", Module: "tls", Mandatory: true},
	{ID: "tls.protocols", Module: "tls", Mandatory: true},
	{ID: "http.response", Module: "http", Mandatory: true},
}

// Modules every selection is compared with when stating coverage.
var allModules = []string{"dns", "email", "tls", "http"}

// Unselected lists the baseline modules a run will not assess.
func Unselected(run *authz.Run) []string {
	selected := run.Modules()
	var out []string
	for _, m := range allModules {
		if !slices.Contains(selected, m) {
			out = append(out, m)
		}
	}
	return out
}

// beforeCIDRs is replaced only by tests to simulate a run ending between
// reading domains and reading CIDRs.
var beforeCIDRs = func() {}

// Build plans the run's scope. An absent or ended run plans nothing.
func Build(run *authz.Run) Plan {
	domains := run.Domains()
	beforeCIDRs()
	ranges := run.CIDRs()
	if len(domains)+len(ranges) == 0 || run.Check() != nil {
		return Plan{Blockers: []string{
			"this build cannot execute checks (they arrive at M2)",
			"no authorized run: nothing is planned",
		}}
	}
	p := Plan{Blockers: []string{"this build cannot execute checks (they arrive at M2)"}}
	modules := run.Modules()
	for _, domain := range domains {
		for _, check := range catalogue {
			if slices.Contains(modules, check.Module) {
				check.Target = domain
				p.Checks = append(p.Checks, check)
			}
		}
	}
	for _, r := range ranges {
		p.Blockers = append(p.Blockers, "no checks are defined for address ranges yet: "+r.String())
		if run.Network() == "public" && netaddr.SpecialUse(r) {
			p.Blockers = append(p.Blockers, "private or special-use range on a public run would be blocked: "+r.String())
		}
	}
	if !run.Settings().Resolver.IsValid() {
		p.Blockers = append(p.Blockers, "no resolver is configured; the system resolver is examined from M1-C")
	}
	return p
}

// Catalogue is every check that can be planned.
func Catalogue() []Check { return slices.Clone(catalogue) }
