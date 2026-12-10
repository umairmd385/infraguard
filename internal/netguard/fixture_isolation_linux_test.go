//go:build linux

package netguard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
)

// P2-I02, P2-I03: a test that replaces the destination policy, the port, the
// resolver or the trust roots may run only where nothing can leave the machine.
// The namespace's own view in /proc/net is read, never sysfs (which lists the
// host's interfaces from inside a new namespace) and never an environment
// variable. Anything unreadable or not in the expected form is not isolation.

type netState struct {
	dev, route         string
	route6, ifInet6    *string // nil: the file does not exist
	disableIPv6Setting *string
}

// egress returns the ways out that were observed, or an error when the state
// cannot be understood.
func egress(s netState) ([]string, error) {
	var out []string
	lines := strings.Split(strings.TrimRight(s.dev, "\n"), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "Inter-|") || !strings.HasPrefix(strings.TrimSpace(lines[1]), "face |") {
		return nil, errors.New("the interface table is empty or not in the expected form")
	}
	loopback := false
	for _, line := range lines[2:] {
		name, counters, ok := strings.Cut(line, ":")
		fields := strings.Fields(counters)
		if name = strings.TrimSpace(name); !ok || name == "" || len(fields) != 16 {
			return nil, fmt.Errorf("unreadable interface line %q", line)
		}
		for _, f := range fields {
			if _, err := strconv.ParseUint(f, 10, 64); err != nil {
				return nil, fmt.Errorf("unreadable interface line %q", line)
			}
		}
		if name == "lo" {
			loopback = true
		} else {
			out = append(out, "interface "+name)
		}
	}
	if !loopback {
		out = append(out, "no loopback in the interface table")
	}
	lines = strings.Split(strings.TrimRight(s.route, "\n"), "\n")
	if f := strings.Fields(lines[0]); len(f) < 2 || f[0] != "Iface" || f[1] != "Destination" {
		return nil, errors.New("the IPv4 route table is empty or not in the expected form")
	}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 11 {
			return nil, fmt.Errorf("unreadable IPv4 route line %q", line)
		}
		out = append(out, "IPv4 route via "+f[0])
	}
	disabled := s.disableIPv6Setting != nil && strings.TrimSpace(*s.disableIPv6Setting) == "1" &&
		(s.ifInet6 == nil || strings.TrimSpace(*s.ifInet6) == "")
	if s.route6 == nil || strings.TrimSpace(*s.route6) == "" {
		if !disabled {
			return nil, errors.New("no IPv6 route table, and IPv6 is not established as disabled")
		}
		return out, nil
	}
	for _, line := range strings.Split(strings.TrimRight(*s.route6, "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 10 || len(f[0]) != 32 || len(f[4]) != 32 {
			return nil, fmt.Errorf("unreadable IPv6 route line %q", line)
		}
		if f[9] != "lo" {
			out = append(out, "IPv6 route via "+f[9])
		}
	}
	return out, nil
}

func readNetState() (netState, error) {
	var s netState
	for path, into := range map[string]*string{"/proc/net/dev": &s.dev, "/proc/net/route": &s.route} {
		b, err := os.ReadFile(path)
		if err != nil {
			return s, err
		}
		*into = string(b)
	}
	for path, into := range map[string]**string{"/proc/net/ipv6_route": &s.route6, "/proc/net/if_inet6": &s.ifInet6,
		"/proc/sys/net/ipv6/conf/all/disable_ipv6": &s.disableIPv6Setting} {
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return s, err
		}
		text := string(b)
		*into = &text
	}
	return s, nil
}

// requireIsolatedFixture fails (it never skips) unless this process is in a
// namespace with no way out. Run such tests with scripts/fixture/run-fixture-tests.sh.
func requireIsolatedFixture(t testing.TB) {
	t.Helper()
	s, err := readNetState()
	var v []string
	if err == nil {
		v, err = egress(s)
	}
	if err != nil {
		t.Fatalf("cannot show network isolation (%v); a fixture test that replaces the destination policy was not run: it needs a namespace with no way out", err)
	}
	if len(v) > 0 {
		t.Fatalf("this fixture test replaces the destination policy and needs a namespace with no way out (%s); run it with scripts/fixture/run-fixture-tests.sh", strings.Join(v, ", "))
	}
}

const (
	devHead   = "Inter-|   Receive\n face |bytes\n"
	counters  = " 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	loOnlyDev = devHead + "    lo:" + counters
	routeHead = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
	zero32    = "00000000000000000000000000000000"
)

func route6Line(dev string) string {
	return zero32 + " 00 " + zero32 + " 00 " + zero32 + " ffffffff 00000001 00000000 00200200 " + dev + "\n"
}

func str(s string) *string { return &s }

func cleanState() netState {
	return netState{dev: loOnlyDev, route: routeHead, route6: str(route6Line("lo")), ifInet6: str("x lo\n"), disableIPv6Setting: str("0\n")}
}

func TestEgressPositiveControls(t *testing.T) {
	if v, err := egress(cleanState()); err != nil || len(v) != 0 {
		t.Fatalf("a loopback-only namespace is refused: %v %v", v, err)
	}
	disabled := cleanState()
	disabled.route6, disabled.ifInet6, disabled.disableIPv6Setting = nil, nil, str("1\n")
	if v, err := egress(disabled); err != nil || len(v) != 0 {
		t.Fatalf("verified disabled IPv6 is refused: %v %v", v, err)
	}
	for name, c := range map[string]struct {
		edit func(*netState)
		want string
	}{
		"another interface": {func(s *netState) { s.dev += "  eth0:" + counters }, "interface eth0"},
		"an IPv4 route":     {func(s *netState) { s.route += "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" }, "IPv4 route via eth0"},
		"an IPv6 route":     {func(s *netState) { s.route6 = str(route6Line("lo") + route6Line("eth0")) }, "IPv6 route via eth0"},
	} {
		s := cleanState()
		c.edit(&s)
		v, err := egress(s)
		if err != nil || !strings.Contains(strings.Join(v, ";"), c.want) {
			t.Errorf("%s: not observed as %q: %v %v", name, c.want, v, err)
		}
	}
}

// Anything unreadable or malformed is an error, never "no violations".
func TestEgressRefusesUnreadableState(t *testing.T) {
	for name, edit := range map[string]func(*netState){
		"empty interface table":  func(s *netState) { s.dev = "" },
		"header only":            func(s *netState) { s.dev = devHead },
		"garbage interfaces":     func(s *netState) { s.dev = devHead + "garbage\n" },
		"short counters":         func(s *netState) { s.dev = devHead + "lo: 1 2\n" },
		"non-numeric counters":   func(s *netState) { s.dev = strings.Replace(loOnlyDev, " 0", " x", 1) },
		"empty IPv4 table":       func(s *netState) { s.route = "" },
		"garbage IPv4 table":     func(s *netState) { s.route = "nothing\n" },
		"short IPv4 line":        func(s *netState) { s.route += "eth0 1\n" },
		"missing IPv6 table":     func(s *netState) { s.route6 = nil },
		"empty IPv6 table":       func(s *netState) { s.route6 = str("") },
		"short IPv6 line":        func(s *netState) { s.route6 = str("lo\n") },
		"disabled yet addressed": func(s *netState) { s.route6, s.disableIPv6Setting = nil, str("1\n") },
	} {
		s := cleanState()
		edit(&s)
		if v, err := egress(s); err == nil {
			t.Errorf("%s: not reported as unreadable (violations %v)", name, v)
		}
	}
}
