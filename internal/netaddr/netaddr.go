// Package netaddr classifies addresses from configuration. It performs no I/O
// and deliberately does not import net.
package netaddr

import (
	"errors"
	"net/netip"
)

// Cloud endpoints blocked on every network and as resolvers (SAFETY-CONTRACT,
// ADR-0010, decision O-9). Sources: docs/design/M1-C-DESTINATIONS.md.
var blocked = func() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, s := range []string{
		"169.254.169.254", "169.254.170.2", "169.254.170.23", "fd00:ec2::254",
		"fd00:ec2::23", "fd20:ce::254", "100.100.100.200", "168.63.129.16",
		"fd00:c1::a9fe:a9fe",
	} {
		m[netip.MustParseAddr(s)] = true
	}
	return m
}()

var (
	errSyntax     = errors.New("must be a literal IP address, optionally with a port")
	errPort       = errors.New("port must be 1-65535 and not 853")
	errBlocked    = errors.New("address is a blocked cloud endpoint")
	errUnused     = errors.New("address cannot be a resolver")
	errTransition = errors.New("IPv4 transition address forms are not accepted")
)

// IPv6 forms that carry an IPv4 address. Their meaning depends on the network,
// so the denylist cannot be enforced on them reliably.
var transitionPrefixes = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),    // well-known NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("::/96"),           // IPv4-compatible
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("2001::/32"),       // Teredo
}

// transitionForm expects an unmapped address. A NAT64 prefix chosen by a
// network operator cannot be recognised (LIMITATIONS).
func transitionForm(a netip.Addr) bool {
	if !a.Is6() || a == netip.IPv6Loopback() {
		return false
	}
	for _, p := range transitionPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	b := a.As16()
	return isatapIdentifier(b[8:12])
}

// ISATAP marks the interface identifier (bits 64-95) under any prefix: 0000:5efe,
// or 0200:5efe with the universal/local bit set. The address check and the
// prefix check (reachesISATAP) both use these two values.
var isatapIdentifiers = [2][4]byte{{0x00, 0x00, 0x5e, 0xfe}, {0x02, 0x00, 0x5e, 0xfe}}

func isatapIdentifier(id []byte) bool {
	return [4]byte(id) == isatapIdentifiers[0] || [4]byte(id) == isatapIdentifiers[1]
}

// TransitionForm reports whether a carries an IPv4 address in an IPv6
// transition form.
func TransitionForm(a netip.Addr) bool { return transitionForm(a.Unmap()) }

// BlockedCloudEndpoint reports whether a, possibly IPv4-mapped, is a blocked
// cloud endpoint.
func BlockedCloudEndpoint(a netip.Addr) bool { return blocked[a.Unmap()] }

// ParseResolver validates a configured resolver value (ADR-0010). It does not
// contact anything.
func ParseResolver(s string) (netip.AddrPort, error) {
	var zero netip.AddrPort
	addr, err := netip.ParseAddr(s)
	port := uint16(53)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return zero, errSyntax
		}
		addr, port = ap.Addr(), ap.Port()
	}
	if addr.Zone() != "" {
		return zero, errSyntax
	}
	if port == 0 || port == 853 {
		return zero, errPort
	}
	addr = addr.Unmap()
	if BlockedCloudEndpoint(addr) {
		return zero, errBlocked
	}
	if transitionForm(addr) {
		return zero, errTransition
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return zero, errUnused
	}
	return netip.AddrPortFrom(addr, port), nil
}
