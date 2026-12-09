package netaddr

import (
	"net/netip"
	"testing"
)

// isatapID is the ISATAP interface-identifier test, restated from RFC 5214 for
// this oracle only: bits 64-95 are 0000:5efe or 0200:5efe (the u/l bit may be
// set), under any prefix.
func isatapID(a netip.Addr) bool {
	if !a.Is6() {
		return false
	}
	b := a.As16()
	id := uint32(b[8])<<24 | uint32(b[9])<<16 | uint32(b[10])<<8 | uint32(b[11])
	return id == 0x00005efe || id == 0x02005efe
}

// isatapIntersects is the independent oracle for a prefix: some address of p
// has an ISATAP identifier. It is interval arithmetic on the two 64-bit halves
// (no enumeration, no shared code with production). Every address whose
// identifier (the low half) lies in [id<<32, id<<32|0xffffffff] matches, under
// any upper half; a prefix shorter than /64 spans many upper halves and so
// always intersects.
func isatapIntersects(p netip.Prefix) bool {
	if !p.Addr().Is6() {
		return false
	}
	if p.Bits() <= 64 {
		return true
	}
	b := p.Masked().Addr().As16()
	var lo uint64
	for _, x := range b[8:] {
		lo = lo<<8 | uint64(x)
	}
	hi := lo | (^uint64(0) >> uint(p.Bits()-64))
	for _, id := range []uint64{0x00005efe, 0x02005efe} {
		first, last := id<<32, id<<32|0xffffffff
		if lo <= last && first <= hi {
			return true
		}
	}
	return false
}

// refusedByPolicy is the whole address policy, ISATAP included, written out here
// independently of PublicDestination, from the table alone.
func refusedByPolicy(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || blocked[a] || a == awsResolver6 || isatapID(a) {
		return true
	}
	for _, p := range transitionPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	if a.Is6() && !globalUnicast6.Contains(a) {
		return true
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// P1 oracle: a prefix is "special use" exactly when some address in it is one
// that a public run may never connect to (other than an ISATAP pattern). It
// enumerates, which production code must never do, so it is bounded here.
func TestSpecialUseAgreesWithTheAddressPolicyEnumerated(t *testing.T) {
	var seeds []netip.Addr
	add := func(s string) {
		a := netip.MustParseAddr(s)
		seeds = append(seeds, a)
		for _, n := range []netip.Addr{a.Prev(), a.Next()} {
			if n.IsValid() {
				seeds = append(seeds, n)
			}
		}
	}
	for _, p := range notPublic {
		first, last := ends(p)
		add(first.String())
		add(last.String())
	}
	for _, p := range transitionPrefixes {
		first, last := ends(p)
		add(first.String())
		add(last.String())
	}
	for a := range blocked {
		add(a.String())
	}
	for _, s := range []string{
		"fd00:ec2::253", "93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700::1111", "2001:4860:4860::8888",
		"2001:1ff::1", "2001:200::1", "2a00::1", "3fff:fff::1", "4000::1", "::ffff:93.184.216.34",
		"::ffff:192.0.2.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "::ffff:198.17.255.255",
		"2606:4700::5efe:a00:1", "2606:4700::200:5efe:a00:1", "64:ff9b::808:808", "168.63.129.15",
	} {
		add(s)
	}
	checked := 0
	for _, seed := range seeds {
		lo, hi := 24, 32
		if seed.Is6() {
			lo, hi = 116, 128
		}
		for bits := lo; bits <= hi; bits++ {
			p, err := seed.Prefix(bits)
			if err != nil {
				continue
			}
			want := false
			for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
				if refusedByPolicy(a) != !PublicDestination(a) {
					t.Fatalf("the oracle and PublicDestination disagree on %s", a)
				}
				if refusedByPolicy(a) {
					want = true
					break
				}
			}
			if got := SpecialUse(p); got != want {
				t.Errorf("SpecialUse(%s) = %v, but the address policy says %v", p, got, want)
			}
			checked++
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d prefixes checked", checked)
	}
}

// Whole prefixes of any size, decided from the table alone (no enumeration):
// every one of these contains an address that is never a public destination,
// or none does.
func TestSpecialUseWholePrefixes(t *testing.T) {
	for s, want := range map[string]bool{
		// wider than a blocked block, containing it
		"192.0.0.0/16": true, "198.0.0.0/8": true, "203.0.0.0/16": true, "192.88.0.0/16": true, "100.0.0.0/8": true,
		"168.63.0.0/16": true, "168.0.0.0/8": true, // a blocked cloud endpoint (168.63.129.16) inside
		"0.0.0.0/1": true, "128.0.0.0/1": true, "64.0.0.0/2": true, // reach 127/8, 169.254/16 etc.
		"2000::/3": true, "2001::/16": true, "2001::/24": true, "2002::/15": true, "3fff::/16": true,
		"2001:db8::/48": true, "64:ff9b::/96": true, "64:ff9b:1::/48": true, "2001:0:abcd::/48": true, // Teredo
		"::ffff:192.0.2.0/120": true, "::ffff:10.0.0.0/104": true, "::ffff:0:0/96": true, "::ffff:169.254.0.0/112": true,
		"fd00:ec2::/32": true, "fe80::/10": true, "4000::/3": true,
		// IPv6 outside 2000::/3 and longer than /64 (the identifier rule does not reach these)
		"fe80::/120": true, "fd00::/120": true, "ff02::/120": true, "::1/128": true, "4000::/120": true, "1fff:ffff:ffff:ffff:8000::/65": true,
		"3000::/120": false, "2fff:ffff:ffff:ffff:8000::/65": false,
		// ISATAP (both identifier variants): every address refused, and every wider prefix reaches one
		"2606:4700::5efe:a00:0/120": true, "2606:4700::200:5efe:a00:0/120": true, "2606:4700::5efe:a00:1/128": true,
		"2606:4700::200:5efe:a00:1/128": true, "2606:4700::5efe:0:0/96": true, "2606:4700::200:5efe:0:0/96": true,
		"2606:4700::5efe:0:0/95": true, "2606:4700:0:0:0:5e00::/88": true, "2606:4700:0:0:0:5d00::/88": false, "2606:4700::/65": true, "2606:4700::/64": true,
		"2606:4700::/48": true, "2606:4700::/32": true, "2001:4860::/32": true, "2a00::/12": true, "2001:200::/23": true,
		"2606:4700:0:0:200::/72": true, "2606:4700:0:0:300::/72": false, "2606:4700:0:0:100::/72": false, "2606:4700:0:0:200::/71": true,
		"2606:4700:0:0:400::/71": false, "2606:4700:0:0:1:5efe:0:0/96": false, "2606:4700::300:5efe:0:0/96": false,
		"2606:4700::5eff:0:0/96": false, "2606:4700::5efd:0:0/96": false, "2606:4700::5efd:a00:0/120": false,
		"2606:4700::5efd:a00:1/128": false, "2606:4700::5efe:ffff:ffff/128": true, "2606:4700::201:5efe:0:1/128": false,
		// clean
		"93.184.216.0/24": false, "8.0.0.0/7": false, "0.0.0.0/0": true, "1.0.0.0/8": false, "168.62.0.0/16": false, "168.64.0.0/16": false,
		"::ffff:93.184.216.0/120": false, // an IPv4 public range written mapped is the IPv4 range
		// narrow IPv6 prefixes that do not reach an ISATAP identifier
		"2606:4700::/120": false, "2606:4700::/96": false, "2606:4700:0:0:8000::/65": false,
	} {
		if got := SpecialUse(netip.MustParsePrefix(s)); got != want {
			t.Errorf("SpecialUse(%s) = %v, want %v", s, got, want)
		}
	}
}

// The resolver exceptions (a private or loopback resolver is allowed) are not
// destination exceptions.
func TestResolverAllowancesAreNotDestinationAllowances(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.2", "192.168.1.1", "fd00::1"} {
		if _, err := ParseResolver(s); err != nil {
			t.Errorf("resolver %s refused: %v", s, err)
		}
		a := netip.MustParseAddr(s)
		if PublicDestination(a) || !SpecialUse(netip.PrefixFrom(a, a.BitLen())) {
			t.Errorf("%s must not be a public destination", s)
		}
	}
}

// Random prefixes of up to 2^10 addresses, against the enumerated address policy.
func FuzzSpecialUseAgreesWithTheAddressPolicy(f *testing.F) {
	for _, s := range []string{"192.0.2.0", "168.63.129.0", "93.184.216.0", "2001:db8::", "2606:4700::", "::ffff:192.0.2.0", "64:ff9b::", "2001::"} {
		a := netip.MustParseAddr(s)
		f.Add(a.AsSlice(), uint8(a.BitLen()-6))
	}
	f.Fuzz(func(t *testing.T, raw []byte, bits uint8) {
		a, ok := netip.AddrFromSlice(raw)
		if !ok || a.Zone() != "" {
			return
		}
		hostBits := a.BitLen() - int(bits)
		if hostBits < 0 || hostBits > 10 {
			return
		}
		p, err := a.Prefix(int(bits))
		if err != nil {
			return
		}
		want := false
		for x := p.Addr(); x.IsValid() && p.Contains(x); x = x.Next() {
			if refusedByPolicy(x) != !PublicDestination(x) {
				t.Fatalf("the oracle and PublicDestination disagree on %s", x)
			}
			if refusedByPolicy(x) {
				want = true
				break
			}
		}
		if got := SpecialUse(p); got != want {
			t.Fatalf("SpecialUse(%s) = %v, but the address policy says %v", p, got, want)
		}
	})
}

// P1-R1: ISATAP is an address pattern, but the whole-prefix contract holds for
// it too. Checked with interval arithmetic over every prefix length, around
// both identifiers and the bit boundaries where a prefix starts to fix them.
func TestSpecialUseISATAPAgreesWithTheIntervalOracle(t *testing.T) {
	bases := []string{
		"2606:4700::5efe:0:0", "2606:4700::200:5efe:0:0", "2606:4700::5efd:ffff:ffff", "2606:4700::5eff:0:0",
		"2606:4700:0:0:1:5efe:0:0", "2606:4700:0:0:300:5efe:0:0", "2606:4700:0:0:8000:5efe:0:0", "2606:4700:0:0:0:5efe:ffff:ffff",
		"2606:4700:0:0:200:5efe:ffff:ffff", "2606:4700:0:0:202:5efe:0:0", "2606:4700:0:0:0:5e00::", "2606:4700:0:0:0:5eff:ffff:ffff",
		"2606:4700::ffff:ffff:ffff:ffff", "2606:4700::", "2606:4700:0:1::", "2606:4700:0:0:1::",
	}
	n := 0
	for _, s := range bases {
		a := netip.MustParseAddr(s)
		for bits := 33; bits <= 128; bits++ { // above /32 so no other rule of the table applies
			p, _ := a.Prefix(bits)
			if got, want := SpecialUse(p), isatapIntersects(p); got != want {
				t.Errorf("SpecialUse(%s) = %v, but the identifier pattern %v", p, got, want)
			}
			n++
		}
	}
	if n < 1500 {
		t.Fatalf("only %d prefixes checked", n)
	}
}

// Both ISATAP counterexamples, in the three places the policy is used.
func TestISATAPPrefixesAreNotPublicDestinations(t *testing.T) {
	for s, want := range map[string]bool{ // true: refused
		"2606:4700::5efe:a00:0/120": true, "2606:4700::200:5efe:a00:0/120": true, "2606:4700::5efd:a00:0/120": false,
	} {
		p := netip.MustParsePrefix(s)
		refused := 0
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			if !PublicDestination(a) {
				refused++
			}
		}
		if (refused == 256) != want || (refused != 0 && refused != 256) {
			t.Errorf("%s: runtime refuses %d of 256", s, refused)
		}
		if SpecialUse(p) != want {
			t.Errorf("SpecialUse(%s) = %v, runtime refuses %d of 256", s, !want, refused)
		}
	}
}

// An invalid prefix is never a public range.
func TestSpecialUseRefusesInvalidPrefixes(t *testing.T) {
	for _, p := range []netip.Prefix{{}, netip.PrefixFrom(netip.Addr{}, 8), netip.PrefixFrom(netip.MustParseAddr("2606:4700::"), 129),
		netip.PrefixFrom(netip.MustParseAddr("93.184.216.0"), 33), netip.PrefixFrom(netip.MustParseAddr("93.184.216.0"), -1),
		netip.PrefixFrom(netip.MustParseAddr("fe80::1%eth0"), 64)} {
		if !SpecialUse(p) {
			t.Errorf("SpecialUse(%v) = false for an invalid prefix", p)
		}
	}
}

// Random prefixes inside 2606:4700::/32 (where no other rule applies), steered
// toward the identifier bits, against the interval oracle.
func FuzzSpecialUseISATAPIdentifier(f *testing.F) {
	f.Add(uint32(0x00005efe), uint8(96), uint8(0))
	f.Add(uint32(0x02005efe), uint8(120), uint8(7))
	f.Add(uint32(0x00005efd), uint8(100), uint8(1))
	f.Add(uint32(0x02005eff), uint8(71), uint8(2))
	f.Fuzz(func(t *testing.T, id uint32, bits, low uint8) {
		if bits < 33 || bits > 128 {
			return
		}
		b := [16]byte{0x26, 0x06, 0x47, 0x00}
		b[8], b[9], b[10], b[11] = byte(id>>24), byte(id>>16), byte(id>>8), byte(id)
		b[15] = low
		p, _ := netip.AddrFrom16(b).Prefix(int(bits))
		if got, want := SpecialUse(p), isatapIntersects(p); got != want {
			t.Fatalf("SpecialUse(%s) = %v, but the identifier pattern %v", p, got, want)
		}
	})
}
