package netaddr

import (
	"net/netip"
	"testing"
)

// isatapOnly reports whether a is refused only because it has an ISATAP
// interface identifier. That is an address pattern, not a range: the guard
// refuses such addresses one by one and no prefix is refused for containing them.
func isatapOnly(a netip.Addr) bool {
	b := a.As16()
	return a.Is6() && (b[8] == 0 || b[8] == 2) && b[9] == 0 && b[10] == 0x5e && b[11] == 0xfe
}

// refusedBesidesISATAP is the address policy with the ISATAP pattern left out:
// an address is refused for any other reason (written out here independently of
// PublicDestination, from the table alone).
func refusedBesidesISATAP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || blocked[a] || a == awsResolver6 {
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
				if !isatapOnly(a.Unmap()) && refusedBesidesISATAP(a) != !PublicDestination(a) {
					t.Fatalf("the oracle and PublicDestination disagree on %s", a)
				}
				if refusedBesidesISATAP(a) {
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
		// clean
		"93.184.216.0/24": false, "8.0.0.0/7": false, "1.0.0.0/8": false, "168.62.0.0/16": false, "168.64.0.0/16": false,
		"2606:4700::/32": false, "2606:4700::/64": false, "2001:4860::/32": false, "2001:200::/23": false, "2a00::/12": false,
		"::ffff:93.184.216.0/120": false, // an IPv4 public range written mapped is the IPv4 range
		// an ISATAP pattern is not a range
		"2606:4700::/48": false,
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
			if !isatapOnly(x.Unmap()) && refusedBesidesISATAP(x) != !PublicDestination(x) {
				t.Fatalf("the oracle and PublicDestination disagree on %s", x)
			}
			if refusedBesidesISATAP(x) {
				want = true
				break
			}
		}
		if got := SpecialUse(p); got != want {
			t.Fatalf("SpecialUse(%s) = %v, but the address policy says %v", p, got, want)
		}
	})
}
