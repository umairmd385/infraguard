// Package planner lists, offline, what a run would check. It resolves nothing
// and takes targets and settings from one authorized run only.
package planner

import (
	"slices"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/netaddr"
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
var (
	allModules     = []string{"dns", "email", "tls", "http"}
	passiveModules = []string{"discovery"}
	activeModules  = []string{"port-scan", "service-detection", "vuln-check", "web-passive"}
	repoModules    = []string{"repo-secrets"}
)

var passiveCatalogue = []Check{
	{ID: "discovery.shodan", Module: "discovery"},
	{ID: "discovery.censys", Module: "discovery"},
	{ID: "discovery.subfinder", Module: "discovery"},
	{ID: "discovery.amass", Module: "discovery"},
}

var activeCatalogue = []Check{
	{ID: "active.port-scan", Module: "port-scan"},
	{ID: "active.service-detection", Module: "service-detection"},
	{ID: "active.vuln-check", Module: "vuln-check"},
	{ID: "active.web-passive", Module: "web-passive"},
}

var repoCatalogue = []Check{
	{ID: "repo.secrets", Module: "repo-secrets"},
}

// PassiveCatalogue is every passive discovery check that can be planned (M3).
func PassiveCatalogue() []Check { return slices.Clone(passiveCatalogue) }

// ActiveCatalogue is every active scanner check that can be planned (M4).
func ActiveCatalogue() []Check { return slices.Clone(activeCatalogue) }

// RepoCatalogue is every offline repository check that can be planned (M4).
func RepoCatalogue() []Check { return slices.Clone(repoCatalogue) }

// Unselected lists the modules a run will not assess.
func Unselected(run *authz.Run) []string {
	universe := allModules
	switch run.Activity() {
	case "passive":
		universe = passiveModules
	case "active":
		universe = activeModules
	case "repository":
		universe = repoModules
	}
	selected := run.Modules()
	var out []string
	for _, m := range universe {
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
	repos := run.Repositories()
	if len(domains)+len(ranges)+len(repos) == 0 || run.Check() != nil {
		return Plan{Blockers: []string{
			"no authorized run: nothing is planned",
		}}
	}
	var p Plan
	modules := run.Modules()
	if run.Activity() == "repository" {
		for _, repoPath := range repos {
			for _, check := range repoCatalogue {
				if slices.Contains(modules, check.Module) {
					check.Target = repoPath
					p.Checks = append(p.Checks, check)
				}
			}
		}
		return p
	}
	if run.Activity() == "active" {
		for _, target := range domains {
			for _, check := range activeCatalogue {
				if slices.Contains(modules, check.Module) {
					check.Target = target
					p.Checks = append(p.Checks, check)
				}
			}
		}
		for _, r := range ranges {
			for _, check := range activeCatalogue {
				if slices.Contains(modules, check.Module) {
					check.Target = r.String()
					p.Checks = append(p.Checks, check)
				}
			}
		}
		if len(domains) > 0 && run.Network() == "public" {
			p.Blockers = append(p.Blockers, "active public domains require live DNS TXT control verification before scanning")
		}
		if !run.Settings().Resolver.IsValid() {
			p.Blockers = append(p.Blockers, "no resolver is configured; the system resolver is examined from M1-C")
		}
		return p
	}
	if run.Activity() == "passive" {
		providers := run.Providers()
		if slices.Contains(modules, "discovery") {
			for _, domain := range domains {
				for _, prov := range providers {
					p.Checks = append(p.Checks, Check{
						ID:     "discovery." + prov,
						Module: "discovery",
						Target: domain,
					})
				}
			}
		}
		for _, r := range ranges {
			p.Blockers = append(p.Blockers, "passive discovery does not scan address ranges: "+r.String())
		}
		if !run.Settings().Resolver.IsValid() {
			p.Blockers = append(p.Blockers, "no resolver is configured; the system resolver is examined from M1-C")
		}
		return p
	}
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
