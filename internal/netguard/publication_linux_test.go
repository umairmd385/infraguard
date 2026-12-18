//go:build linux

package netguard

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/store"
)

// P3-R1 H01 over the real ledger and report store: after a ledger failure that
// does not by itself break the storage, only an aborted report is publishable.

type stored struct {
	g    *Guard
	led  *unrecorded
	h    Handle
	root string
	id   string
}

func storedGuard(t *testing.T) stored {
	t.Helper()
	requireIsolatedFixture(t)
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
	root := filepath.Join(base, "reports")
	g, err := Open(run, root)
	if errors.Is(err, store.ErrFilesystem) {
		t.Skipf("no qualified filesystem here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.rates = unpaced
	g.permit = func([]netip.Addr) bool { return true }
	g.port, g.roots = web.port, web.roots
	led := &unrecorded{ledger: g.store}
	g.store = led
	return stored{g, led, issue(t, g, "http.response", webOps...), root, run.RunID()}
}

// completed is what a supervisor that saw every check pass would publish.
func completed(s stored) findings.Report {
	now := time.Now().UTC()
	return findings.Report{
		SchemaVersion: findings.SchemaVersion, ToolVersion: "test", RunID: s.id,
		Activity: "baseline", Network: "public",
		Modules: []string{"dns"}, NotAssessed: []string{"email", "tls", "http"},
		Policy:  findings.Policy{FailOn: "high", FailOnMinConfidence: "medium", MinConclusiveRatio: 0.8},
		Digests: map[string]string{"config": strings.Repeat("0", 64)},
		Start:   now, End: now,
		Execution: "complete", Outcome: "no_findings",
		Coverage: findings.Coverage{Status: "sufficient", Conclusive: 1, Applicable: 1, Ratio: 1},
		Checks: []findings.Check{{ID: "dns.resolution", Version: "1", Target: app, State: findings.Pass, Mandatory: true,
			EndpointCoverage: findings.Unverified, Completeness: findings.Complete, Observations: []findings.Observation{{ID: app, Status: findings.Observed}}}},
	}
}

func onlyAbortedIsPublishable(t *testing.T, s stored, rep findings.Report) {
	t.Helper()
	if _, err := s.g.Publish(rep); !errors.Is(err, store.ErrNotComplete) {
		t.Fatalf("complete publication: %v", err)
	}
	if res, err := store.Inspect(s.root, s.id); err != nil || res.Published {
		t.Fatalf("%+v %v", res, err)
	}
	rep.Execution, rep.Outcome = "aborted", "undetermined"
	if _, err := s.g.Publish(rep); err != nil {
		t.Fatalf("aborted publication: %v", err)
	}
	if res, err := store.Inspect(s.root, s.id); err != nil || !res.Published || res.Succeeded() {
		t.Fatalf("%+v %v", res, err)
	}
}

func refusing(action, phase string) func(map[string]string) bool {
	return func(data map[string]string) bool {
		return data["action"] == action && (data["outcome"] == "") == (phase == "intent")
	}
}

func TestRefusedRecordReachesPublication(t *testing.T) {
	for name, c := range map[string]struct {
		action, phase string
		closedPort    bool
	}{
		"intent":                      {"tcp", "intent", false},
		"outcome of a success":        {"http", "outcome", false},
		"outcome of a failed connect": {"tcp", "outcome", true},
	} {
		t.Run(name, func(t *testing.T) {
			requireIsolatedFixture(t)
			s := storedGuard(t)
			if c.closedPort {
				s.g.port = 1
			}
			rep := completed(s) // prepared before the failure, as a supervisor's would be
			s.led.refuse = refusing(c.action, c.phase)
			if _, err := s.g.Get(context.Background(), s.h, loopback); err == nil {
				t.Fatal("the request succeeded")
			}
			s.led.refuse = nil
			if err := s.g.store.Err(); err != nil {
				t.Fatalf("setup: this failure must not be a storage failure: %v", err)
			}
			onlyAbortedIsPublishable(t, s, rep)
		})
	}
}

// The real ledger refusing a record by itself, with nothing injected.
func TestRecordRefusedByTheRealLedgerStopsTheGuard(t *testing.T) {
	s := storedGuard(t)
	rep := completed(s)
	if err := s.g.record("connection", map[string]string{"Not A Key": "x"}); !errors.Is(err, audit.ErrRecord) {
		t.Fatal(err)
	}
	if _, err := s.g.Get(context.Background(), s.h, loopback); !errors.Is(err, audit.ErrRecord) {
		t.Errorf("a later request: %v", err)
	}
	onlyAbortedIsPublishable(t, s, rep)
}
