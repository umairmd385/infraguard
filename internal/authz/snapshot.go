// Package authz turns a configuration file into one authorized Run and ends it
// when that stops being true (AUTHORIZATION-MODEL, ADR-0006, ADR-0013). It
// performs no network activity and verifies nothing live.
package authz

import (
	"net/netip"
	"slices"
	"time"

	"example.invalid/infraguard/internal/config"
	"example.invalid/infraguard/internal/hostname"
	"example.invalid/infraguard/internal/netaddr"
)

// watched is a file whose content the snapshot depends on.
type watched struct {
	path   string
	max    int64
	digest string
}

// snapshot is the immutable content of a run: what was read and what it allows.
// It never leaves this package.
type snapshot struct {
	runID, activity, network, grantID string
	activities, modules               []string
	domains, excludedDomains          []string
	cidrs, excluded, grantCIDRs       []netip.Prefix
	digests                           map[string]string
	files                             []watched
	settings                          config.Config

	notBefore, notAfter time.Time // zero without a grant

	wall0 time.Time
	mono0 time.Duration
}

func (s *snapshot) valid() bool { return s != nil && s.runID != "" }

func within(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (s *snapshot) allowsName(name string) bool {
	c, err := hostname.Canonical(name)
	return s.valid() && err == nil && slices.Contains(s.domains, c) && !slices.Contains(s.excludedDomains, c)
}

func (s *snapshot) allowsAddressTarget(a netip.Addr) bool {
	return s.valid() && within(s.cidrs, a.Unmap()) && s.permitsDestination(a)
}

func (s *snapshot) permitsDestination(a netip.Addr) bool {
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
