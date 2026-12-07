//go:build linux

package netguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// stuckPort accepts nothing more: a connect to it stays in flight.
func stuckPort(t *testing.T) uint16 {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := errors.Join(unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}), unix.Listen(fd, 0)); err != nil {
		t.Fatal(err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	port := sa.(*unix.SockaddrInet4).Port
	for range 8 {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond)
		if err != nil {
			return uint16(port)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	t.Fatal("setup: the backlog never filled")
	return 0
}

// privateRun is authorized by a grant that ends at notAfter.
func privateRun(t *testing.T, resolver string, notAfter time.Time) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	doc := []byte("approved\n")
	sum := sha256.Sum256(doc)
	grants := `version: 1
grants:
  - id: GR-1
    activity: baseline
    network: private
    assets: [app.example.com]
    cidrs: [10.0.0.0/24]
    activities: [private-baseline]
    not_before: ` + time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) + `
    not_after: ` + notAfter.UTC().Format(time.RFC3339) + `
    approved_by: Name
    reference: T-1
    document: a.txt
    document_sha256: ` + hex.EncodeToString(sum[:]) + "\n"
	config := `version: 1
project: {name: p, environment: e}
scope: {domains: [app.example.com]}
assessment: {activity: baseline, network: private, modules: [http], dns_timeout: 10s}
authorization: {grants_file: grants.yaml, grant_id: GR-1}
dns: {resolver: "` + resolver + `"}
`
	if err := errors.Join(os.Chmod(dir, 0o700),
		os.WriteFile(filepath.Join(dir, "a.txt"), doc, 0o600),
		os.WriteFile(filepath.Join(dir, "grants.yaml"), []byte(grants), 0o600),
		os.WriteFile(filepath.Join(dir, "c.yaml"), []byte(config), 0o600)); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "c.yaml")
}

// N37: expiry and revocation interrupt each kind of operation in flight.
func TestExpiryAndRevocationInterruptWhatIsInFlight(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0") // never accepts: handshake hangs
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	hang := newTarget(t, 1, func(c net.Conn) { _, _ = c.Read(make([]byte, 1)) })
	phases := map[string]uint16{
		"dns query": 0, "connect": stuckPort(t),
		"handshake": netip.MustParseAddrPort(silent.Addr().String()).Port(), "header read": hang.port,
	}
	for phase, port := range phases {
		for _, how := range []string{"revoked", "expired"} {
			t.Run(phase+" "+how, func(t *testing.T) {
				d := newServer(t)
				if phase != "dns query" {
					d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
				}
				notAfter := time.Now().Add(time.Hour)
				if how == "expired" {
					notAfter = time.Now().Add(3 * time.Second).Truncate(time.Second)
				}
				path := privateRun(t, d.addr, notAfter)
				g, _, _, _ := newGuardAt(t, path)
				g.permit = func([]netip.Addr) bool { return true }
				g.port, g.roots = port, hang.roots
				h := issue(t, g, "http.response", webOps...)
				before := runtime.NumGoroutine()
				stopped := notAfter
				if how == "revoked" {
					time.AfterFunc(300*time.Millisecond, func() { _ = os.WriteFile(path, []byte("changed"), 0o600) })
					stopped = time.Now().Add(300 * time.Millisecond)
				}
				got, err := g.Get(context.Background(), h, loopback)
				late := time.Since(stopped)
				if err == nil || got.Status != 0 || late < 0 || late > time.Second {
					t.Fatalf("%+v %v, %v after the run stopped", got, err, late)
				}
				for i := 0; runtime.NumGoroutine() > before && i < 100; i++ {
					time.Sleep(10 * time.Millisecond)
				}
				if n := runtime.NumGoroutine(); n > before {
					t.Errorf("%d goroutines left", n-before)
				}
			})
		}
	}
}

// One name with two addresses is still one name. Linux serves all of 127/8.
func TestAddressesSharingANameShareItsRate(t *testing.T) {
	second := netip.MustParseAddr("127.0.0.2")
	for name, set := range map[string]func(*rates){
		"tcp":  func(r *rates) { r.tcpEach = 4 },
		"http": func(r *rates) { r.httpEach = 4 },
	} {
		s := newTarget(t, 1, reply(ok))
		newTarget(t, 1, reply(ok), netip.AddrPortFrom(second, s.port).String())
		g, _, h := reaching(t, s)
		d := newServer(t)
		d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1", app + ". 60 IN A 127.0.0.2"}}))
		g.resolver = netip.MustParseAddrPort(d.addr)
		set(&g.rates)
		start := time.Now()
		for _, addr := range []netip.Addr{loopback, second} {
			if _, err := g.Get(context.Background(), h, addr); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if took := time.Since(start); took < 250*time.Millisecond-slack {
			t.Errorf("%s: one name, two addresses, in %v", name, took)
		}
	}
}
