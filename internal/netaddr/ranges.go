package netaddr

import "net/netip"

func prefixList(in ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(in))
	for i, s := range in {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var (
	// SAFETY-CONTRACT: the ranges a private grant may name.
	private = prefixList("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
	special = prefixList("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "fe80::/10", "ff00::/8")
)

// InPrivateRanges reports whether p lies wholly inside one private range.
func InPrivateRanges(p netip.Prefix) bool {
	for _, r := range private {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// SpecialUse reports whether p touches private or special-use space. It is a
// coarse refusal for public grants; the full destination table is M1-C.
func SpecialUse(p netip.Prefix) bool {
	for _, list := range [][]netip.Prefix{private, special} {
		for _, r := range list {
			if r.Overlaps(p) {
				return true
			}
		}
	}
	return false
}
