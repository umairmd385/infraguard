package authz

import (
	"net/netip"
	"testing"
)

func addrs(in ...string) (out []netip.Addr) {
	for _, s := range in {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestOneForbiddenAnswerBlocksTheTarget(t *testing.T) { // AT-07
	r := newFixture(t).mustOpen(newClock())
	if !r.ScopePermitsAll(addrs("10.1.0.200", "10.1.0.201")) {
		t.Fatal("setup: granted answers refused")
	}
	for _, bad := range []string{"93.184.216.34", "10.2.0.1", "10.1.0.9", "169.254.169.254", "fd00:c1::a9fe:a9fe"} {
		if r.ScopePermitsAll(addrs("10.1.0.200", bad)) {
			t.Errorf("mixed answer with %s permitted", bad)
		}
	}
	if r.ScopePermitsAll(nil) {
		t.Error("no addresses permitted")
	}
}

// The public branch must use the full table, not the coarse grant refusal.
func TestPublicScopeUsesTheFullTable(t *testing.T) {
	s := &snapshot{runID: "x", network: "public"}
	for _, a := range addrs("192.0.2.1", "198.18.0.1", "203.0.113.9", "168.63.129.16", "2001:db8::1", "3fff::1", "5f00::1") {
		if s.permitsDestination(a) {
			t.Errorf("%s permitted", a)
		}
	}
	if !s.permitsDestination(netip.MustParseAddr("93.184.216.34")) {
		t.Error("public address refused")
	}
}
