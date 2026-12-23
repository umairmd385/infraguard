package cli

import (
	"testing"

	"github.com/umairmd385/infraguard/internal/config"
)

// A scanner's requests inside a tunnel are not paced by the guard, so the rate
// it is told is the smaller of the two configured ones.
func TestScannerRate(t *testing.T) {
	for _, c := range []struct{ global, each, want int }{{2, 1, 1}, {5, 5, 5}, {3, 5, 3}, {20, 4, 4}} {
		if got := scannerRate(config.Assessment{HTTPPerSecond: c.global, PerTargetHTTPPerSecond: c.each}); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

func TestScanAddressPrefersIPv4(t *testing.T) {
	for want, ips := range map[string][]string{
		"203.0.113.7": {"2001:db8::7", "203.0.113.7", "203.0.113.8"},
		"2001:db8::7": {"2001:db8::7"},
		"":            nil,
	} {
		if got := scanAddress(ips); got != want {
			t.Errorf("%v: %q, want %q", ips, got, want)
		}
	}
}
