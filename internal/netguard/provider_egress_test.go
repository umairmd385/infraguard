package netguard

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestProviderEgressAllowlistDNSRebindingAndPortLock(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "ig-pe-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	_ = os.Chmod(sockDir, 0o700)

	pe, err := StartProviderEgress(context.Background(), sockDir, ProviderPolicy{
		AllowedHosts: []string{"api.shodan.io", "rebind.example.org"},
		LookupFunc: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "rebind.example.org" {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pe.Close()

	sendCONNECT := func(method, target string) string {
		c, err := net.Dial("unix", pe.SocketPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		req := &http.Request{Method: method, Host: target, URL: &url.URL{Host: target}}
		if method == http.MethodGet {
			req.URL = &url.URL{Scheme: "http", Host: target, Path: "/"}
		}
		if err := req.Write(c); err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line)
	}

	if got := sendCONNECT(http.MethodGet, "api.shodan.io:443"); !strings.Contains(got, "405") {
		t.Fatalf("expected 405 for non-CONNECT, got %q", got)
	}
	if got := sendCONNECT(http.MethodConnect, "api.shodan.io:80"); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for port 80, got %q", got)
	}
	if got := sendCONNECT(http.MethodConnect, "169.254.169.254:443"); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for metadata IP, got %q", got)
	}
	if got := sendCONNECT(http.MethodConnect, "127.0.0.1:443"); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for loopback IP, got %q", got)
	}
	if got := sendCONNECT(http.MethodConnect, "evil.example:443"); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for non-allowlisted host, got %q", got)
	}
	if got := sendCONNECT(http.MethodConnect, "rebind.example.org:443"); !strings.Contains(got, "403") {
		t.Fatalf("expected 403 for DNS rebinding to metadata IP, got %q", got)
	}
	if pe.Rejected() < 6 {
		t.Fatalf("expected >=6 rejections, got %d", pe.Rejected())
	}

	// Ensure invalid ProviderPolicy rejects IP literals and empty hosts.
	if _, err := StartProviderEgress(context.Background(), sockDir, ProviderPolicy{AllowedHosts: []string{"127.0.0.1"}}); err == nil {
		t.Fatal("expected error when AllowedHosts contains raw IP literal")
	}
	_ = io.Discard
}
