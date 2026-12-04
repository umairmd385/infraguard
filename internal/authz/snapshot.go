// Package authz turns a loaded configuration into an immutable authorization
// Snapshot and watches that it remains true (AUTHORIZATION-MODEL, ADR-0006).
// It performs no network activity and verifies nothing live.
package authz

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	"example.invalid/infraguard/internal/hostname"
	"example.invalid/infraguard/internal/netaddr"
)

// watched is a file whose content the snapshot depends on.
type watched struct {
	path   string
	max    int64
	digest string
}

// Snapshot is what one run is permitted to do. All fields are private and every
// accessor returns a copy. The zero value permits nothing.
type Snapshot struct {
	runID, activity, network, grantID string
	activities, modules               []string
	domains, excludedDomains          []string
	cidrs, excluded, grantCIDRs       []netip.Prefix
	digests                           map[string]string
	files                             []watched

	notBefore, notAfter time.Time // zero without a grant

	wall0 time.Time
	mono0 time.Duration
}

func (s *Snapshot) valid() bool { return s != nil && s.runID != "" }

// RunID identifies this run.
func (s *Snapshot) RunID() string { return s.get().runID }

// Activity is the authorized activity.
func (s *Snapshot) Activity() string { return s.get().activity }

// Network is the authorized network.
func (s *Snapshot) Network() string { return s.get().network }

// GrantID is empty when no grant is needed.
func (s *Snapshot) GrantID() string { return s.get().grantID }

// Activities lists the grant activities this run uses.
func (s *Snapshot) Activities() []string { return slices.Clone(s.get().activities) }

// Modules lists the selected modules.
func (s *Snapshot) Modules() []string { return slices.Clone(s.get().modules) }

// Domains lists the names in scope after exclusions.
func (s *Snapshot) Domains() []string { return slices.Clone(s.get().domains) }

// CIDRs lists declared address ranges; exclusions still apply inside them.
func (s *Snapshot) CIDRs() []netip.Prefix { return slices.Clone(s.get().cidrs) }

// ExcludedDomains lists excluded names.
func (s *Snapshot) ExcludedDomains() []string { return slices.Clone(s.get().excludedDomains) }

// ExcludedCIDRs lists excluded ranges.
func (s *Snapshot) ExcludedCIDRs() []netip.Prefix { return slices.Clone(s.get().excluded) }

// Digests are the SHA-256 values of the files read: config, grants, document.
func (s *Snapshot) Digests() map[string]string { return maps.Clone(s.get().digests) }

// NotAfter is the grant expiry, if there is a grant.
func (s *Snapshot) NotAfter() (time.Time, bool) {
	return s.get().notAfter, !s.get().notAfter.IsZero()
}

func (s *Snapshot) get() *Snapshot {
	if !s.valid() {
		return &Snapshot{}
	}
	return s
}

func within(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

// AllowsName reports an exact canonical match with a name in scope.
func (s *Snapshot) AllowsName(name string) bool {
	c, err := hostname.Canonical(name)
	return err == nil && slices.Contains(s.get().domains, c) && !slices.Contains(s.get().excludedDomains, c)
}

// AllowsAddressTarget reports whether a is itself a declared target.
func (s *Snapshot) AllowsAddressTarget(a netip.Addr) bool {
	return within(s.get().cidrs, a.Unmap()) && s.ScopePermitsDestination(a)
}

// ScopePermitsDestination applies exclusions, blocked endpoints and the grant
// to an address a name in scope might resolve to. It is NOT the full
// destination policy, which netguard adds at M1-C.
func (s *Snapshot) ScopePermitsDestination(a netip.Addr) bool {
	a = a.Unmap()
	switch {
	case !s.valid() || !a.IsValid() || a.Zone() != "":
		return false
	case netaddr.BlockedCloudEndpoint(a) || netaddr.TransitionForm(a) || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.IsUnspecified():
		return false
	case within(s.excluded, a):
		return false
	case s.network == "private":
		return within(s.grantCIDRs, a) && netaddr.InPrivateRanges(netip.PrefixFrom(a, a.BitLen()))
	case s.network == "public":
		return !netaddr.SpecialUse(netip.PrefixFrom(a, a.BitLen()))
	}
	return false
}
