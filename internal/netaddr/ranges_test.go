package netaddr

import (
	"net/netip"
	"testing"
)

func TestInPrivateRanges(t *testing.T) {
	for s, want := range map[string]bool{
		"10.0.0.0/8": true, "10.1.2.0/24": true, "172.16.0.0/12": true, "172.31.255.0/24": true,
		"192.168.0.0/16": true, "100.64.0.0/10": true, "fc00::/7": true, "fd12:3456::/48": true,
		"10.0.0.0/7": false, "172.32.0.0/24": false, "192.169.0.0/24": false, "8.8.8.0/24": false,
		"127.0.0.0/8": false, "169.254.0.0/16": false, "fe80::/10": false, "::1/128": false,
		"2001:db8::/120": false, "0.0.0.0/0": false, "::/0": false,
	} {
		if got := InPrivateRanges(netip.MustParsePrefix(s)); got != want {
			t.Errorf("InPrivateRanges(%s) = %v", s, got)
		}
	}
}

// SpecialUse judges a whole prefix by the destination table (P1), ISATAP included.
func TestSpecialUse(t *testing.T) {
	for s, want := range map[string]bool{
		"10.1.0.0/24": true, "127.0.0.1/32": true, "169.254.0.0/16": true, "100.64.1.0/24": true,
		"0.0.0.0/8": true, "224.0.0.0/4": true, "240.0.0.0/4": true, "fd00::/8": true,
		"fe80::/64": true, "::1/128": true, "ff02::/16": true, "0.0.0.0/0": true, "::/0": true,
		"8.0.0.0/7": false, "93.184.216.0/24": false, "2606:4700::/120": false,
	} {
		if got := SpecialUse(netip.MustParsePrefix(s)); got != want {
			t.Errorf("SpecialUse(%s) = %v", s, got)
		}
	}
}
