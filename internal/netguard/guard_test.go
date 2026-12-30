package netguard

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/store"
)

type fakeStore struct {
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	records    []string // "type operation"
	fail       error
	noSend     bool                         // appends naming a transport fail
	noDial     bool                         // appends naming a destination address fail
	slow       func(data map[string]string) // delays a write, as a slow disk would
	outcomes   []string                     // of what was sent
	transports []string                     // one per datagram or connection intended
	full       error                        // the next append fails while the store still looks healthy
	failOn     func(typ string, data map[string]string) error
	logged     []map[string]string // every record accepted, with its type
	published  []findings.Report
}

// Publication is tested over the real store, in the engine package.
func (f *fakeStore) AddEvidence(findings.Evidence) error { return f.fail }
func (f *fakeStore) AddInput([]byte) error               { return f.fail }
func (f *fakeStore) Publish(r findings.Report) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.published = append(f.published, r)
	return "", f.fail
}

func (f *fakeStore) Audit(typ string, data map[string]string) error {
	if f.slow != nil {
		f.slow(data)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	if f.full != nil {
		return f.full
	}
	if f.failOn != nil {
		if err := f.failOn(typ, data); err != nil {
			return err
		}
	}
	if f.noDial && data["address"] != "" {
		return store.ErrWrite
	}
	if f.noSend && data["transport"] != "" {
		return store.ErrWrite
	}
	f.records = append(f.records, typ+" "+data["operation"])
	logged := maps.Clone(data)
	logged["_type"] = typ
	f.logged = append(f.logged, logged)
	if data["outcome"] != "" {
		f.outcomes = append(f.outcomes, data["outcome"])
	}
	if data["transport"] != "" && data["address"] == "" && data["outcome"] == "" {
		f.transports = append(f.transports, data["transport"])
	}
	return nil
}
func (f *fakeStore) Context() context.Context { return f.ctx }
func (f *fakeStore) Distrust(error)           {}
func (f *fakeStore) Err() error               { f.mu.Lock(); defer f.mu.Unlock(); return f.fail }
func (f *fakeStore) Close() error             { f.cancel(); return nil }
func (f *fakeStore) Seal([]byte) error        { return f.fail }

func (f *fakeStore) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.transports)
}

func (f *fakeStore) results() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.outcomes)
}

func (f *fakeStore) log() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.records) }

const baseConfig = `version: 1
project: {name: p, environment: e}
scope:
  domains: [app.example.com, other.example.com, mismatch.example.net]
  dkim_selectors: {app.example.com: [s1]}
assessment: {activity: baseline, network: public, modules: [dns, email, tls, http], dns_timeout: 1s}
`

// Never contacted: tests that query supply their own resolver.
const unusedResolver = "192.0.2.1:53"

func withResolver(addr string) string { return baseConfig + "dns: {resolver: \"" + addr + "\"}\n" }

func newRun(t *testing.T, config string) (*authz.Run, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "c.yaml")
	if err := errors.Join(os.Chmod(dir, 0o700), os.WriteFile(path, []byte(config), 0o600)); err != nil {
		t.Fatal(err)
	}
	run, err := authz.Open(t.Context(), path, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.Cancel)
	return run, path
}

func newGuard(t *testing.T) (*Guard, *fakeStore, *authz.Run, string) {
	t.Helper()
	return newGuardFor(t, withResolver(unusedResolver))
}

func newGuardFor(t *testing.T, config string) (*Guard, *fakeStore, *authz.Run, string) {
	t.Helper()
	_, path := newRun(t, config)
	return newGuardAt(t, path)
}

// newGuardAt opens a run from a configuration on disk with a fake store.
func newGuardAt(t *testing.T, path string) (*Guard, *fakeStore, *authz.Run, string) {
	t.Helper()
	fs := &fakeStore{}
	old := createStore
	createStore = func(parent context.Context, _, _ string) (ledger, error) {
		fs.ctx, fs.cancel = context.WithCancel(parent)
		return fs, nil
	}
	t.Cleanup(func() { createStore = old })
	run, err := authz.Open(t.Context(), path, authz.SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.Cancel)
	g, err := Open(run, "unused")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.rates = unpaced // pacing has tests of its own
	return g, fs, run, path
}

const app = "app.example.com"

func issue(t *testing.T, g *Guard, check string, ops ...string) Handle {
	t.Helper()
	h, err := g.Issue(check, app, ops...)
	if err != nil {
		t.Fatalf("%s %v: %v", check, ops, err)
	}
	return h
}

// act performs op and reports whether the action itself ran.
func act(g *Guard, h Handle, op string) (ran bool, err error) {
	_, err = perform(context.Background(), g, h, op, func(context.Context) (int, error) { ran = true; return 1, nil })
	return ran, err
}

func TestIssueAllowsOnlyTheModulesOperations(t *testing.T) {
	g, _, _, _ := newGuard(t)
	for check, ops := range map[string][]string{
		"dns.resolution": {"dns:app.example.com:A", "dns:app.example.com:DNSKEY", "dns:example.com:CAA", "dns:com:CAA"},
		"email.mx":       {"dns:app.example.com:MX"},
		"email.dmarc":    {"dns:_dmarc.app.example.com:TXT"},
		"email.dkim":     {"dns:s1._domainkey.app.example.com:TXT"},
		"http.response":  {"dns:app.example.com:AAAA", "tcp:443", "tls", "http:GET"},
		"tls.protocols":  {"dns:app.example.com:A", "tcp:443", "tls"},
	} {
		issue(t, g, check, ops...)
	}
	for _, c := range []struct{ check, asset, op string }{
		{"dns.resolution", app, "dns:app.example.com:TXT"},
		{"dns.resolution", app, "dns:other.example.com:A"},
		{"dns.resolution", app, "dns:example.com:A"}, // parents are for CAA only
		{"dns.resolution", app, "dns:ample.com:CAA"}, // not on a label boundary
		{"dns.resolution", app, "tcp:443"},
		{"email.dkim", app, "dns:s2._domainkey.app.example.com:TXT"},
		{"email.dmarc", app, "dns:_dmarc.app.example.com:MX"},
		{"tls.protocols", app, "http:GET"},
		{"tls.protocols", app, "tcp:22"},
		{"http.response", app, "http:POST"},
		{"http.response", "evil.example.net", "tcp:443"},
		{"http.response", "sub.app.example.com", "tcp:443"},
		{"port.scan", app, "tcp:443"},
		{"email.records", app, "dns:app.example.com:MX"},
	} {
		if _, err := g.Issue(c.check, c.asset, c.op); !errors.Is(err, ErrRefused) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if _, err := g.Issue("dns.resolution", app); !errors.Is(err, ErrRefused) {
		t.Errorf("empty operation set: %v", err)
	}
}

func TestZeroClosedForeignAndWrongOperationHandles(t *testing.T) { // AT-05
	g, fs, _, _ := newGuard(t)
	closed := issue(t, g, "tls.protocols", "tcp:443")
	g.Release(closed)
	wrong := issue(t, g, "tls.protocols", "tcp:443")
	for name, c := range map[string]struct {
		h  Handle
		op string
	}{"zero": {Handle{}, "tcp:443"}, "closed": {closed, "tcp:443"}, "wrong operation": {wrong, "tls"}} {
		before := len(fs.log())
		ran, err := act(g, c.h, c.op)
		if ran || !errors.Is(err, ErrRefused) {
			t.Errorf("%s: ran=%v err=%v", name, ran, err)
		}
		if got := fs.log()[before:]; len(got) != 1 || got[0] != "blocked "+c.op {
			t.Errorf("%s: recorded %v", name, got)
		}
	}
	// Misuse fails the check: even its granted operation is now refused.
	if ran, err := act(g, wrong, "tcp:443"); ran || !errors.Is(err, ErrRefused) || !errors.Is(wrong.Err(), ErrRefused) {
		t.Errorf("failed handle: ran=%v err=%v handle=%v", ran, err, wrong.Err())
	}
}

func TestRunsCannotShareHandles(t *testing.T) { // AT-06
	g1, _, r1, _ := newGuard(t)
	h := issue(t, g1, "tls.protocols", "tcp:443")
	g2, fs2, r2, _ := newGuard(t)
	if r1.RunID() == r2.RunID() {
		t.Fatal("setup")
	}
	before := len(fs2.log())
	if ran, err := act(g2, h, "tcp:443"); ran || !errors.Is(err, ErrRefused) {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
	// Refused as foreign: recorded as blocked, with no intent to act.
	if got := fs2.log()[before:]; !slices.Equal(got, []string{"blocked tcp:443"}) {
		t.Fatalf("recorded %v", got)
	}
	if ran, err := act(g1, h, "tcp:443"); !ran || err != nil {
		t.Fatalf("owner: ran=%v err=%v", ran, err)
	}
}

func TestIntentIsRecordedBeforeTheActionAndFailureSendsNothing(t *testing.T) { // S15
	g, fs, _, _ := newGuard(t)
	h := issue(t, g, "http.response", "dns:app.example.com:A", "tcp:443")
	for op, typ := range map[string]string{"dns:app.example.com:A": "query", "tcp:443": "connection"} {
		_, err := perform(context.Background(), g, h, op, func(context.Context) (int, error) {
			if log := fs.log(); log[len(log)-1] != typ+" "+op {
				t.Errorf("%s: not recorded before acting: %v", op, log)
			}
			return 0, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	fs.mu.Lock()
	fs.full = store.ErrWrite // the intent's own write is the first failure
	fs.mu.Unlock()
	if ran, err := act(g, h, "tcp:443"); ran || !errors.Is(err, store.ErrWrite) {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
}

func TestEndedOrRevokedRunActsOnNothingAndDiscardsLateResults(t *testing.T) {
	for name, stop := range map[string]func(*Guard, *fakeStore, *authz.Run, string){
		"cancelled":    func(_ *Guard, _ *fakeStore, r *authz.Run, _ string) { r.Cancel() },
		"revoked":      func(_ *Guard, _ *fakeStore, _ *authz.Run, p string) { _ = os.WriteFile(p, []byte("x"), 0o600) },
		"guard closed": func(g *Guard, _ *fakeStore, _ *authz.Run, _ string) { g.Close() },
		"store failed": func(_ *Guard, f *fakeStore, _ *authz.Run, _ string) {
			f.mu.Lock()
			f.fail = store.ErrWrite
			f.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			g, fs, run, path := newGuard(t)
			h := issue(t, g, "tls.protocols", "tcp:443")
			got, err := perform(context.Background(), g, h, "tcp:443", func(context.Context) (int, error) {
				stop(g, fs, run, path)
				return 7, nil
			})
			if err == nil || got != 0 {
				t.Errorf("late result released: %d %v", got, err)
			}
			if ran, err := act(g, h, "tcp:443"); ran || err == nil {
				t.Errorf("acted afterwards: ran=%v err=%v", ran, err)
			}
		})
	}
}

func TestCancellationReachesTheAction(t *testing.T) {
	for name, stop := range map[string]func(*Guard, *authz.Run, context.CancelFunc){
		"run":    func(_ *Guard, r *authz.Run, _ context.CancelFunc) { r.Cancel() },
		"caller": func(_ *Guard, _ *authz.Run, c context.CancelFunc) { c() },
		"guard":  func(g *Guard, _ *authz.Run, _ context.CancelFunc) { g.Close() },
	} {
		g, _, run, _ := newGuard(t)
		h := issue(t, g, "tls.protocols", "tcp:443")
		ctx, cancel := context.WithCancel(context.Background())
		_, err := perform(ctx, g, h, "tcp:443", func(ctx context.Context) (int, error) {
			if d, ok := ctx.Deadline(); !ok || time.Until(d) > 10*time.Second {
				t.Errorf("%s: no operation deadline", name)
			}
			stop(g, run, cancel)
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
				t.Errorf("%s: action not interrupted", name)
			}
			return 0, nil
		})
		if err == nil {
			t.Errorf("%s: result released", name)
		}
		cancel()
	}
}

// The real store: the records exist on disk under the run's own identifier.
func TestOpenUsesTheRunsOwnStorage(t *testing.T) {
	// Needs TMPDIR on ext4: tmpfs, a common /tmp, is not qualified.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err == nil {
		err = os.Chmod(base, 0o700)
	}
	if err != nil {
		t.Fatal(err)
	}
	run, _ := newRun(t, withResolver(unusedResolver))
	root := filepath.Join(base, "reports")
	g, err := Open(run, root)
	if errors.Is(err, store.ErrFilesystem) || errors.Is(err, store.ErrUnsupported) {
		t.Skipf("no qualified filesystem here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	h := issue(t, g, "tls.protocols", "tcp:443")
	if ran, err := act(g, h, "tcp:443"); !ran || err != nil {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
	// Refusals with nothing or junk to name must still be recorded.
	_, _ = act(g, Handle{}, "tcp:443")
	_, _ = g.Issue("no.check", strings.Repeat("\xff", 2000))
	log, err := os.ReadFile(filepath.Join(root, run.RunID(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(log), `"type":"blocked"`); n != 2 {
		t.Errorf("%d blocked records, want 2", n)
	}
	for _, typ := range []string{"authorization", "handle", "connection"} {
		if !strings.Contains(string(log), `"type":"`+typ+`"`) {
			t.Errorf("no %s record", typ)
		}
	}
}

func TestOpenRefusesAnEndedRun(t *testing.T) {
	run, _ := newRun(t, withResolver(unusedResolver))
	run.Cancel()
	for _, r := range []*authz.Run{run, nil} {
		if _, err := Open(r, "unused"); err == nil {
			t.Error("opened")
		}
	}
}
