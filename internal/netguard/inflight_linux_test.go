//go:build linux

package netguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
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

// peers are listeners that hang at each phase, reporting when the client's
// socket closes.
type peers struct {
	ports  map[string]uint16
	hang   *target
	closed chan time.Time
}

func hangingPeers(t *testing.T) peers {
	t.Helper()
	p := peers{closed: make(chan time.Time, 1)}
	silent, err := net.Listen("tcp", "127.0.0.1:0") // reads, never answers: handshake hangs
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, c)
				p.closed <- time.Now()
				_ = c.Close()
			}()
		}
	}()
	p.hang = newTarget(t, 1, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1))
		p.closed <- time.Now()
	})
	p.ports = map[string]uint16{
		"dns query": 0, "connect": stuckPort(t),
		"handshake": netip.MustParseAddrPort(silent.Addr().String()).Port(), "header read": p.hang.port,
	}
	return p
}

// interrupt stops an operation in flight and returns how long after the stop
// it returned, or the server saw its socket close if that was later.
func interrupt(t *testing.T, p peers, phase, how string, delay time.Duration) time.Duration {
	t.Helper()
	d := newServer(t)
	if phase != "dns query" {
		d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
	}
	notAfter := time.Now().Add(time.Hour)
	if how == "expired" {
		notAfter = time.Now().Add(3 * time.Second).Truncate(time.Second)
	}
	path := privateRun(t, d.addr, notAfter)
	g, _, run, _ := newGuardAt(t, path)
	requireIsolatedFixture(t)
	g.permit = func([]netip.Addr) bool { return true }
	g.port, g.roots = p.ports[phase], p.hang.roots
	h := issue(t, g, "http.response", webOps...)
	before := runtime.NumGoroutine()
	stopped := notAfter
	var timer *time.Timer
	switch how {
	case "revoked":
		stopped = time.Now().Add(delay)
		timer = time.AfterFunc(delay, func() { _ = os.WriteFile(path, []byte("changed"), 0o600) })
	case "cancelled":
		stopped = time.Now().Add(delay)
		timer = time.AfterFunc(delay, run.Cancel)
	}
	if timer != nil {
		defer timer.Stop()
	}
	got, err := g.Get(context.Background(), h, loopback)
	late := time.Since(stopped)
	if err == nil || got.Status != 0 || late < 0 {
		t.Fatalf("%+v %v, %v after the run stopped", got, err, late)
	}
	if phase == "handshake" || phase == "header read" {
		select {
		case at := <-p.closed:
			late = max(late, at.Sub(stopped))
		case <-time.After(2 * time.Second):
			t.Fatal("the socket was not closed")
		}
	}
	for i := 0; runtime.NumGoroutine() > before && i < 100; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines left", n-before)
	}
	return late
}

var phases = []string{"dns query", "connect", "handshake", "header read"}

// N37: expiry and revocation interrupt each kind of operation in flight.
func TestExpiryAndRevocationInterruptWhatIsInFlight(t *testing.T) {
	p := hangingPeers(t)
	for _, phase := range phases {
		for _, how := range []string{"revoked", "expired"} {
			t.Run(phase+" "+how, func(t *testing.T) {
				if late := interrupt(t, p, phase, how, 300*time.Millisecond); late > time.Second {
					t.Fatalf("%v after the run stopped", late)
				}
			})
		}
	}
}

// The plan's target: closed within 1 s in 100 repetitions on the test host.
// Not a guarantee under every kernel or filesystem condition.
func TestQualifyCancellationRepeated(t *testing.T) {
	if os.Getenv("INFRAGUARD_QUALIFY") != "1" {
		t.Skip("set INFRAGUARD_QUALIFY=1")
	}
	p := hangingPeers(t)
	for _, phase := range phases {
		for _, how := range []string{"cancelled", "revoked"} {
			var worst time.Duration
			for i := range 100 {
				if !t.Run(phase+" "+how+" "+strconv.Itoa(i), func(t *testing.T) {
					worst = max(worst, interrupt(t, p, phase, how, 50*time.Millisecond))
				}) {
					return
				}
			}
			t.Logf("%s %s: worst of 100 %v", phase, how, worst)
			if worst > time.Second {
				t.Errorf("%s %s: %v", phase, how, worst)
			}
		}
	}
	var worst time.Duration
	for range 100 {
		s, g, _, h := resolving(t)
		s.set(zone(nil))
		g.rates.dns = 1
		if _, err := query(g, h); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		stopped := time.Now().Add(10 * time.Millisecond)
		time.AfterFunc(10*time.Millisecond, cancel)
		if _, err := g.Query(ctx, h, app, "AAAA"); err == nil || s.queries.Load() != 1 {
			t.Fatal("sent after cancellation while waiting")
		}
		worst = max(worst, time.Since(stopped))
		g.Close()
	}
	t.Logf("rate wait cancelled: worst of 100 %v", worst)
	if worst > time.Second {
		t.Error(worst)
	}
}

// One name with two addresses is still one name. Linux serves all of 127/8.
func TestAddressesSharingANameShareItsRate(t *testing.T) {
	requireIsolatedFixture(t)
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
