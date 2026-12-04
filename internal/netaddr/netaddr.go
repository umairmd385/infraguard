// Package netaddr classifies addresses from configuration. It performs no I/O
// and deliberately does not import net.
package netaddr

import (
	"errors"
	"net/netip"
)

// Cloud endpoints blocked on every network and as resolvers (SAFETY-CONTRACT,
// ADR-0010, decision O-9). Verify against provider documentation at M1-C.
var blocked = func() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, s := range []string{
		"169.254.169.254", "169.254.170.2", "169.254.170.23", "fd00:ec2::254",
		"fd00:ec2::23", "fd20:ce::254", "100.100.100.200", "168.63.129.16",
	} {
		m[netip.MustParseAddr(s)] = true
	}
	return m
}()

var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	v4compat   = netip.MustParsePrefix("::/96")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	errSyntax  = errors.New("must be a literal IP address, optionally with a port")
	errPort    = errors.New("port must be 1-65535 and not 853")
	errBlocked = errors.New("address is a blocked cloud endpoint")
	errUnused  = errors.New("address cannot be a resolver")
)

// BlockedCloudEndpoint reports whether a is, or carries inside an IPv6
// transition form, a blocked cloud endpoint.
func BlockedCloudEndpoint(a netip.Addr) bool {
	a = a.Unmap()
	if blocked[a] {
		return true
	}
	b := a.As16()
	switch {
	case nat64.Contains(a) || v4compat.Contains(a):
		return blocked[netip.AddrFrom4([4]byte(b[12:16]))]
	case sixToFour.Contains(a):
		return blocked[netip.AddrFrom4([4]byte(b[2:6]))]
	}
	return false
}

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
	if addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return zero, errUnused
	}
	return netip.AddrPortFrom(addr, port), nil
}
