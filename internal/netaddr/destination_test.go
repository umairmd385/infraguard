package netaddr

import (
	"net/netip"
	"testing"
)

// every address of each blocked block, by its first and last member.
func ends(p netip.Prefix) (first, last netip.Addr) {
	b := p.Masked().Addr().AsSlice()
	first, _ = netip.AddrFromSlice(b)
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ = netip.AddrFromSlice(b)
	return first, last
}

func TestPublicDestinationRefusesEveryBlockedRange(t *testing.T) { // S04
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
		// outside 2000::/3
		"::/3", "4000::/2", "8000::/1",
	} {
		first, last := ends(netip.MustParsePrefix(s))
		for _, a := range []netip.Addr{first, last} {
			if PublicDestination(a) {
				t.Errorf("%s: %s permitted", s, a)
			}
		}
	}
}

func TestPublicDestinationAllowsNeighbours(t *testing.T) {
	for _, s := range []string{
		"1.0.0.0", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.255.255.255",
		"128.0.0.0", "169.253.255.255", "169.255.0.0", "172.15.255.255", "172.32.0.0", "192.0.1.0",
		"192.0.3.0", "192.88.98.255", "192.167.255.255", "192.169.0.0", "198.17.255.255",
		"198.20.0.0", "198.51.99.255", "203.0.114.0", "223.255.255.255",
		"2001:200::", "2001:db9::", "2003::", "3ffe::", "2606:4700::1111", "::ffff:93.184.216.34",
	} {
		if !PublicDestination(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
}

func TestCloudEndpointsAndTransitionFormsAreNeverDestinations(t *testing.T) { // AT-09, AT-10
	grant := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, s := range []string{
		"169.254.169.254", "169.254.170.2", "169.254.170.23", "fd00:ec2::254", "fd00:ec2::23",
		"fd20:ce::254", "100.100.100.200", "168.63.129.16",
		"fd00:c1::a9fe:a9fe",             // D-1
		"fd00:ec2::253",                  // D-3
		"::ffff:169.254.169.254",         // mapped
		"fd12::5efe:a00:1", "64:ff9b::1", // D-4
		"2606:4700::200:5efe:a9fe:a9fe",     // ISATAP in public space
		"fd12::1%eth0", "2606:4700::1%eth0", // zones
	} {
		a := netip.MustParseAddr(s)
		if PublicDestination(a) || PrivateDestination(a, grant) {
			t.Errorf("%s permitted", s)
		}
	}
	if PublicDestination(netip.Addr{}) || PrivateDestination(netip.Addr{}, grant) {
		t.Error("zero address permitted")
	}
}

func TestPrivateDestinationNeedsAPrivateRangeAndTheGrant(t *testing.T) {
	grant := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("fd12::/64"),
		netip.MustParsePrefix("8.8.8.0/24"), netip.MustParsePrefix("127.0.0.0/8")}
	for s, want := range map[string]bool{
		"10.1.0.1": true, "::ffff:10.1.0.1": true, "fd12::1": true,
		"10.1.1.1": false, "fd13::1": false, "8.8.8.8": false, "127.0.0.1": false,
	} {
		if got := PrivateDestination(netip.MustParseAddr(s), grant); got != want {
			t.Errorf("%s = %v", s, got)
		}
	}
}

// D-1 and D-2: Oracle's endpoint is refused as a resolver; AWS's resolvers are not.
func TestResolverAfterDestinationDecisions(t *testing.T) {
	if _, err := ParseResolver("fd00:c1::a9fe:a9fe"); err == nil {
		t.Error("Oracle metadata accepted as resolver")
	}
	for _, s := range []string{"169.254.169.253", "fd00:ec2::253"} {
		if _, err := ParseResolver(s); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
}
