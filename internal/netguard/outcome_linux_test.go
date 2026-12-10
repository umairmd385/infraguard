package netguard

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// unanswered is a loopback port whose accept queue is full, so that Linux drops
// further SYNs and a connect stays pending.
func unanswered(t *testing.T) uint16 {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	to := netip.AddrPortFrom(loopback, uint16(name.(*syscall.SockaddrInet4).Port))
	for range 8 {
		c, err := net.DialTimeout("tcp", to.String(), 300*time.Millisecond)
		if err != nil {
			return to.Port()
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	t.Fatal("the accept queue never filled")
	return 0
}

// The rest of the TCP row of the failure matrix: a connect that never completes,
// and a destination refused at the system call.
func TestPendingAndRefusedConnectionsAreRecorded(t *testing.T) {
	requireIsolatedFixture(t)
	for name, c := range map[string]struct {
		cancel  time.Duration
		refused bool
		want    string
	}{
		"timeout":   {want: "tcp:timeout"},
		"cancelled": {cancel: 300 * time.Millisecond, want: "tcp:cancelled"},
		"refused":   {refused: true, want: "tcp:not-sent"},
	} {
		t.Run(name, func(t *testing.T) {
			requireIsolatedFixture(t)
			d := newServer(t)
			d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
			g, fs, _, _ := newGuardFor(t, strings.Replace(withResolver(d.addr), "dns_timeout: 1s", shortOperation, 1))
			g.permit = func([]netip.Addr) bool { return true }
			g.port = unanswered(t)
			if c.refused {
				// the address was permitted when pinned and is not when connecting
				fs.slow = func(data map[string]string) {
					if data["action"] == "tcp" && data["outcome"] == "" {
						g.permit = func([]netip.Addr) bool { return false }
					}
				}
			}
			h := issue(t, g, "http.response", webOps...)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancel > 0 {
				time.AfterFunc(c.cancel, cancel)
			}
			if got, err := g.Get(ctx, h, loopback); err == nil || got.Status != 0 {
				t.Fatalf("%+v %v", got, err)
			}
			steps, records := actions(fs)
			checkRecords(t, records)
			if !slices.Equal(steps, []string{"tcp:intent", c.want}) {
				t.Errorf("%v, want tcp:intent %s", steps, c.want)
			}
		})
	}
}
