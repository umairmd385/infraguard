package netaddr

import (
	"net/netip"
	"slices"
)

// The destination table (SAFETY-CONTRACT; sources in docs/M1-C-DESTINATIONS.md).
var (
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
	notPublic      = prefixList(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	)
	// A DNS service address: usable as the resolver, never as a target.
	awsResolver6 = netip.MustParseAddr("fd00:ec2::253")
)

// target unmaps a and refuses what no network may connect to.
func target(a netip.Addr) (netip.Addr, bool) {
	a = a.Unmap()
	return a, a.IsValid() && a.Zone() == "" && !BlockedCloudEndpoint(a) && a != awsResolver6 && !transitionForm(a)
}

// PublicDestination reports whether a public run may connect to a.
func PublicDestination(a netip.Addr) bool {
	a, ok := target(a)
	return ok && (a.Is4() || globalUnicast6.Contains(a)) &&
		!slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) })
}

// PrivateDestination reports whether a private run granted these prefixes may
// connect to a. Loopback and link-local lie outside the private ranges.
func PrivateDestination(a netip.Addr, grant []netip.Prefix) bool {
	a, ok := target(a)
	holds := func(p netip.Prefix) bool { return p.Contains(a) }
	return ok && slices.ContainsFunc(private, holds) && slices.ContainsFunc(grant, holds)
}

// canonicalPrefix masks p and writes an IPv4-mapped IPv6 prefix as the IPv4
// prefix it denotes, as the address policy does for an address.
func canonicalPrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// neverDestination reports whether p holds a cloud endpoint, the AWS resolver
// address or a transition form that is given as a range. ISATAP is an address
// pattern, not a range, and is refused per address by the guard.
func neverDestination(p netip.Prefix) bool {
	for a := range blocked {
		if p.Contains(a) {
			return true
		}
	}
	if p.Contains(awsResolver6) {
		return true
	}
	return slices.ContainsFunc(transitionPrefixes, p.Overlaps)
}

// SpecialUse reports whether p holds any address that a public run may never
// connect to. The whole prefix is judged from the destination table, never by
// its ends and never by enumerating it. A public grant, and the plan of a public
// run, refuse such a range; PublicDestination decides each address by the same table.
func SpecialUse(p netip.Prefix) bool {
	p = canonicalPrefix(p)
	if !p.IsValid() {
		return true
	}
	if p.Addr().Is6() && !(globalUnicast6.Bits() <= p.Bits() && globalUnicast6.Contains(p.Addr())) {
		return true // not wholly global unicast
	}
	if slices.ContainsFunc(notPublic, p.Overlaps) {
		return true
	}
	return neverDestination(p)
}
