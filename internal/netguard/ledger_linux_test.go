//go:build linux

package netguard

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/store"
)

// The real ledger failing at every record boundary: nothing may leave that has
// no complete, durable intent record. A file size limit fails the write without
// filling a disk.
func TestRealLedgerFailureNeverLetsAnythingLeaveUnrecorded(t *testing.T) {
	requireIsolatedFixture(t)
	signal.Ignore(syscall.SIGXFSZ)
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	restore := func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) }
	t.Cleanup(restore)

	sawNothing, sawQuery, sawConnection, sawRequest := false, false, false, false
	for extra := 0; extra <= 6000; extra += 100 {
		web := newTarget(t, 1, reply(ok))
		d := newServer(t)
		d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
		run, _ := newRun(t, withResolver(d.addr))
		base, err := filepath.EvalSymlinks(t.TempDir())
		if err == nil {
			err = os.Chmod(base, 0o700)
		}
		if err != nil {
			t.Fatal(err)
		}
		g, err := Open(run, filepath.Join(base, "reports"))
		if errors.Is(err, store.ErrFilesystem) {
			t.Skipf("no qualified filesystem here: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		g.rates = unpaced
		g.permit = func([]netip.Addr) bool { return true }
		g.port, g.roots = web.port, web.roots
		h := issue(t, g, "http.response", webOps...)
		path := filepath.Join(base, "reports", run.RunID(), "audit.jsonl")
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: uint64(info.Size()) + uint64(extra), Max: old.Max}); err != nil {
			t.Fatal(err)
		}
		_, _ = g.Get(context.Background(), h, loopback)
		restore()
		g.Close()

		log, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var queries, connections, handshakes, requests int
		for _, line := range strings.SplitAfter(string(log), "\n") {
			if !strings.HasSuffix(line, "}\n") || strings.Contains(line, `"outcome"`) {
				continue // a torn line records nothing
			}
			if strings.Contains(line, `"transport":"udp"`) {
				queries++
			}
			if strings.Contains(line, `"transport":"tcp"`) {
				connections++
			}
			if strings.Contains(line, `"action":"tls"`) {
				handshakes++
			}
			if strings.Contains(line, `"action":"http"`) {
				requests++
			}
		}
		sent, dialled := int(d.queries.Load()), int(web.accepted.Load())
		if sent > queries || dialled > connections {
			t.Fatalf("limit +%d: %d queries for %d records, %d connections for %d", extra, sent, queries, dialled, connections)
		}
		// P3: a request that reached the server has its handshake and request intents on file
		if gets := strings.Count(web.requests(), "GET "); gets > requests || gets > handshakes {
			t.Fatalf("limit +%d: %d requests for %d request and %d handshake records", extra, gets, requests, handshakes)
		}
		sawRequest = sawRequest || strings.Contains(web.requests(), "GET ")
		sawNothing = sawNothing || sent == 0
		sawQuery = sawQuery || sent > 0 && dialled == 0
		sawConnection = sawConnection || dialled > 0
	}
	if !sawNothing || !sawQuery || !sawConnection || !sawRequest {
		t.Fatalf("setup: the limits did not span the sequence: %v %v %v %v", sawNothing, sawQuery, sawConnection, sawRequest)
	}
}
