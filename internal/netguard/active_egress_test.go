package netguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestActiveEgressPolicyValidationAndRefusals(t *testing.T) {
	// Policy validation (no mutated destCheck, runs without isolated netns fixture).
	badPolicies := []struct {
		name string
		pol  ActivePolicy
	}{
		{"empty cidrs", ActivePolicy{Ports: []uint16{443}}},
		{"empty ports", ActivePolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}}},
		{"loopback in public", ActivePolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, Ports: []uint16{443}}},
		{"public in private", ActivePolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}, Ports: []uint16{443}, Private: true}},
		{"unmasked cidr", ActivePolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")}, Ports: []uint16{443}, Private: true}},
		{"unmasked excluded cidr", ActivePolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}, ExcludedCIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.9/29")}, Ports: []uint16{443}}},
		{"duplicate port", ActivePolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}, Ports: []uint16{443, 443}}},
		{"zero port", ActivePolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}, Ports: []uint16{0}}},
	}
	for _, tc := range badPolicies {
		if _, err := StartActiveEgress(t.Context(), t.TempDir(), tc.pol); !errors.Is(err, ErrActivePolicy) {
			t.Fatalf("%s: got %v, want ErrActivePolicy", tc.name, err)
		}
	}

	sockDir, err := os.MkdirTemp("", "ig-ae-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ae, err := StartActiveEgress(context.Background(), sockDir, ActivePolicy{
		CIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
		Ports: []uint16{443},
	})
	if err != nil {
		t.Fatalf("StartActiveEgress failed: %v", err)
	}
	defer ae.Close()

	send := func(req string) string {
		c, err := net.DialTimeout("unix", ae.SocketPath, 2*time.Second)
		if err != nil {
			t.Fatalf("dial unix proxy: %v", err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, req)
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			t.Fatalf("read status: %v", err)
		}
		return line
	}

	if st := send("GET / HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n"); !strings.Contains(st, "405") {
		t.Fatalf("expected 405 for non-absolute GET, got %q", st)
	}
	for _, bad := range []string{
		"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n",
		"CONNECT evil.example:443 HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT 93.184.216.34:8080 HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT 198.51.100.10:443 HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT [::1]:443 HTTP/1.1\r\nHost: x\r\n\r\n",
	} {
		if st := send(bad); !strings.Contains(st, "403") {
			t.Fatalf("expected 403 for %q, got %q", bad, st)
		}
	}
	aeEx, err := StartActiveEgress(context.Background(), sockDir, ActivePolicy{
		CIDRs:         []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
		ExcludedCIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.8/29")},
		Ports:         []uint16{443},
	})
	if err != nil {
		t.Fatalf("StartActiveEgress with ExcludedCIDRs failed: %v", err)
	}
	defer aeEx.Close()
	if aeEx.allowAddrPort(netip.MustParseAddr("93.184.216.10"), 443) {
		t.Fatal("allowAddrPort permitted IP inside ExcludedCIDRs")
	}
	if !aeEx.allowAddrPort(netip.MustParseAddr("93.184.216.1"), 443) {
		t.Fatal("allowAddrPort blocked non-excluded IP inside granted CIDR")
	}
}

func TestActiveEgressPolicyAddressPortAndRateContainment(t *testing.T) {
	// Start two local echo listeners on loopback: one allowed port, one denied port.
	startEcho := func() (uint16, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(nc net.Conn) {
					defer nc.Close()
					_, _ = io.Copy(nc, nc)
				}(c)
			}
		}()
		return netip.MustParseAddrPort(ln.Addr().String()).Port(), func() { _ = ln.Close() }
	}
	allowPort, stopAllow := startEcho()
	defer stopAllow()
	denyPort, stopDeny := startEcho()
	defer stopDeny()

	// 1. Invalid policy (empty ports, public policy with special-use CIDR) rejected.
	if _, err := StartActiveEgress(t.Context(), t.TempDir(), ActivePolicy{
		CIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Ports: []uint16{allowPort},
	}); !errors.Is(err, ErrActivePolicy) {
		t.Fatalf("public policy with loopback CIDR got %v, want ErrActivePolicy", err)
	}
	if _, err := StartActiveEgress(t.Context(), t.TempDir(), ActivePolicy{
		CIDRs:   []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Private: true,
	}); !errors.Is(err, ErrActivePolicy) {
		t.Fatalf("empty ports got %v, want ErrActivePolicy", err)
	}

	sockDir, err := os.MkdirTemp("", "ig-ae-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ae, err := StartActiveEgress(context.Background(), sockDir, ActivePolicy{
		CIDRs:          []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Ports:          []uint16{allowPort},
		Private:        true,
		RatePerSecond:  2,
		MaxConnections: 3,
	})
	if err != nil {
		t.Fatalf("StartActiveEgress failed: %v", err)
	}
	defer ae.Close()
	requireIsolatedFixture(t)
	ae.policy.CIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	ae.destCheck = func(a netip.Addr) bool { return a == loopback }

	sendReq := func(req string, body string) (string, string) {
		c, err := net.DialTimeout("unix", ae.SocketPath, 2*time.Second)
		if err != nil {
			t.Fatalf("dial unix proxy: %v", err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, req)
		r := bufio.NewReader(c)
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read status line: %v", err)
		}
		for {
			h, err := r.ReadString('\n')
			if err != nil || h == "\r\n" || h == "\n" {
				break
			}
		}
		var echoed string
		if strings.Contains(line, "200") && body != "" {
			_, _ = io.WriteString(c, body)
			if uc, ok := c.(*net.UnixConn); ok {
				_ = uc.CloseWrite()
			}
			b, _ := io.ReadAll(r)
			echoed = string(b)
		}
		return line, echoed
	}

	// Refused: non-absolute GET, disallowed HTTP/CONNECT port, disallowed IP, hostname bypass attempt.
	if st, _ := sendReq("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", ""); !strings.Contains(st, "405") {
		t.Fatalf("expected 405 for non-absolute GET, got %q", st)
	}
	if st, _ := sendReq("GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", ""); !strings.Contains(st, "403") {
		t.Fatalf("expected 403 for HTTP GET on disallowed port 80, got %q", st)
	}
	if st, _ := sendReq("CONNECT 127.0.0.1:"+itoa(int(denyPort))+" HTTP/1.1\r\nHost: x\r\n\r\n", ""); !strings.Contains(st, "403") {
		t.Fatalf("expected 403 for denied port, got %q", st)
	}
	if st, _ := sendReq("CONNECT 192.0.2.50:"+itoa(int(allowPort))+" HTTP/1.1\r\nHost: x\r\n\r\n", ""); !strings.Contains(st, "403") {
		t.Fatalf("expected 403 for ungranted IP, got %q", st)
	}
	if st, _ := sendReq("CONNECT evil.example:"+itoa(int(allowPort))+" HTTP/1.1\r\nHost: x\r\n\r\n", ""); !strings.Contains(st, "403") {
		t.Fatalf("expected 403 for hostname, got %q", st)
	}

	// Allowed: 3 sequential CONNECT requests at 2/s should pace >= 900ms, 4th hits MaxConnections=3.
	start := time.Now()
	for i := 0; i < 3; i++ {
		st, echo := sendReq("CONNECT 127.0.0.1:"+itoa(int(allowPort))+" HTTP/1.1\r\nHost: x\r\n\r\n", "ping")
		if !strings.Contains(st, "200") || echo != "ping" {
			t.Fatalf("allowed connect #%d failed: st=%q echo=%q", i, st, echo)
		}
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("rate limit 2/s failed: 3 connects took only %s", elapsed)
	}
	if st, _ := sendReq("CONNECT 127.0.0.1:"+itoa(int(allowPort))+" HTTP/1.1\r\nHost: x\r\n\r\n", ""); !strings.Contains(st, "429") {
		t.Fatalf("expected 429 on 4th connection exceeding MaxConnections=3, got %q", st)
	}
}
