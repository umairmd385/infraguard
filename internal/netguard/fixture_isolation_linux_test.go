//go:build linux

package netguard

import (
	"os"
	"strings"
	"testing"
)

// P2-I02, P2-I03: a test that replaces the destination policy (permits every
// address, retargets the port, trusts a fixture root) may run only where nothing
// can leave the machine. The namespace's own view in /proc/net is read, never
// sysfs (which lists the host's interfaces from inside a new namespace) and never
// an environment variable (which anything could set).

// egressViolations reports every way out visible in a namespace's /proc/net
// files; empty means loopback only with no route.
func egressViolations(dev, route, route6 string) []string {
	var out []string
	for i, line := range strings.Split(dev, "\n") {
		if i < 2 || !strings.Contains(line, ":") {
			continue
		}
		if name := strings.TrimSpace(line[:strings.Index(line, ":")]); name != "lo" {
			out = append(out, "interface "+name)
		}
	}
	for i, line := range strings.Split(route, "\n") {
		if f := strings.Fields(line); i > 0 && len(f) > 0 {
			out = append(out, "IPv4 route via "+f[0])
		}
	}
	for _, line := range strings.Split(route6, "\n") {
		if f := strings.Fields(line); len(f) >= 10 && f[9] != "lo" {
			out = append(out, "IPv6 route via "+f[9])
		}
	}
	return out
}

// requireIsolatedFixture fails (it never skips) unless this process is in a
// namespace with no way out. Run such tests with scripts/fixture/run-fixture-tests.sh.
func requireIsolatedFixture(t testing.TB) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("cannot establish network isolation (%v); a fixture test that replaces the destination policy was not run", err)
		}
		return string(b)
	}
	route6, err := os.ReadFile("/proc/net/ipv6_route")
	if err != nil {
		route6 = nil // IPv6 disabled: no IPv6 route can exist
	}
	if v := egressViolations(read("/proc/net/dev"), read("/proc/net/route"), string(route6)); len(v) > 0 {
		t.Fatalf("this fixture test replaces the destination policy and needs a namespace with no way out (%s); run it with scripts/fixture/run-fixture-tests.sh", strings.Join(v, ", "))
	}
}

const (
	loOnlyDev = "Inter-|   Receive\n face |bytes\n    lo: 10 1 0 0 0 0 0 0 10 1 0 0 0 0 0 0\n"
	routeHead = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
)

func TestEgressViolationsPositiveControls(t *testing.T) {
	if v := egressViolations(loOnlyDev, routeHead, ""); len(v) != 0 {
		t.Fatalf("a loopback-only namespace is refused: %v", v)
	}
	for name, c := range map[string]struct{ dev, route, route6, want string }{
		"another interface": {loOnlyDev + "  eth0: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n", routeHead, "", "interface eth0"},
		"a veth":            {loOnlyDev + " veth0: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n", routeHead, "", "interface veth0"},
		"an IPv4 route":     {loOnlyDev, routeHead + "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", "", "IPv4 route via eth0"},
		"a route on lo":     {loOnlyDev, routeHead + "lo\t0002000C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n", "", "IPv4 route via lo"},
		"an IPv6 route":     {loOnlyDev, routeHead, "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n", "IPv6 route via eth0"},
	} {
		if v := strings.Join(egressViolations(c.dev, c.route, c.route6), ";"); !strings.Contains(v, c.want) {
			t.Errorf("%s: not detected as %q: %q", name, c.want, v)
		}
	}
	// an IPv6 loopback route is not a way out
	lo6 := "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80200001 lo\n"
	if v := egressViolations(loOnlyDev, routeHead, lo6); len(v) != 0 {
		t.Errorf("an IPv6 loopback route is refused: %v", v)
	}
}
