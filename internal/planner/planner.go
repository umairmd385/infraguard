// Package planner lists, offline, what a run would check. It resolves nothing
// and takes targets only from the authorization snapshot.
package planner

import (
	"slices"

	"example.invalid/infraguard/internal/authz"
	"example.invalid/infraguard/internal/config"
	"example.invalid/infraguard/internal/netaddr"
)

// Check is one planned check. None is implemented before M2.
type Check struct {
	ID, Module, Target string
	Mandatory          bool
}

// Plan is the offline plan.
type Plan struct {
	Checks   []Check
	Blockers []string
}

// Planned identifiers, in output order; mandatory per ADR-0008.
var catalogue = []Check{
	{ID: "dns.resolution", Module: "dns", Mandatory: true},
	{ID: "email.records", Module: "email"},
	{ID: "tls.certificate", Module: "tls", Mandatory: true},
	{ID: "tls.protocols", Module: "tls", Mandatory: true},
	{ID: "http.response", Module: "http", Mandatory: true},
}

// Build plans the snapshot's scope. The configuration supplies only settings
// that cannot add a target or a module.
func Build(c *config.Config, s *authz.Snapshot) Plan {
	p := Plan{Blockers: []string{"this build cannot execute checks (they arrive at M2)"}}
	modules := s.Modules()
	for _, domain := range s.Domains() {
		for _, check := range catalogue {
			if slices.Contains(modules, check.Module) {
				check.Target = domain
				p.Checks = append(p.Checks, check)
			}
		}
	}
	for _, r := range s.CIDRs() {
		p.Blockers = append(p.Blockers, "no checks are defined for address ranges yet: "+r.String())
		if s.Network() == "public" && netaddr.SpecialUse(r) {
			p.Blockers = append(p.Blockers, "private or special-use range on a public run would be blocked: "+r.String())
		}
	}
	if s.RunID() != "" && !c.Resolver.IsValid() {
		p.Blockers = append(p.Blockers, "no resolver is configured; the system resolver is examined from M1-C")
	}
	return p
}
