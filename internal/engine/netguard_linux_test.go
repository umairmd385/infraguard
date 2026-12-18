//go:build linux

// The supervisor over the real authorization, guard and ledger. The only
// traffic is DNS to a resolver on loopback that never answers.
package engine_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/miekg/dns"
	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/store"
)

type real struct {
	run     *authz.Run
	guard   *netguard.Guard
	config  string
	ledger  string
	queries atomic.Int32
	answer  atomic.Pointer[func(*dns.Msg) *dns.Msg] // nil: the resolver never answers
}

// open builds a run granted until notAfter, with its own report directory.
func open(t *testing.T, notAfter time.Time) *real {
	t.Helper()
	r := &real{}
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := silent.ReadFrom(buf)
			if err != nil {
				return
			}
			r.queries.Add(1)
			if f := r.answer.Load(); f != nil {
				q := new(dns.Msg)
				if q.Unpack(buf[:n]) == nil {
					if reply, err := (*f)(q).Pack(); err == nil {
						_, _ = silent.WriteTo(reply, from)
					}
				}
			}
		}
	}()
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
    assets: [a.example.com, b.example.com, c.example.com]
    cidrs: [10.0.0.0/24]
    activities: [private-baseline]
    not_before: ` + time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) + `
    not_after: ` + notAfter.UTC().Format(time.RFC3339) + `
    approved_by: Name
    reference: T-1
    document: a.txt
    document_sha256: ` + hex.EncodeToString(sum[:]) + "\n"
	r.config = filepath.Join(dir, "c.yaml")
	config := `version: 1
project: {name: p, environment: e}
scope: {domains: [a.example.com, b.example.com, c.example.com]}
assessment: {activity: baseline, network: private, modules: [dns], dns_timeout: 10s}
authorization: {grants_file: grants.yaml, grant_id: GR-1}
dns: {resolver: "` + silent.LocalAddr().String() + `"}
`
	if err := errors.Join(os.Chmod(dir, 0o700),
		os.WriteFile(filepath.Join(dir, "a.txt"), doc, 0o600),
		os.WriteFile(filepath.Join(dir, "grants.yaml"), []byte(grants), 0o600),
		os.WriteFile(r.config, []byte(config), 0o600)); err != nil {
		t.Fatal(err)
	}
	if r.run, err = authz.Open(t.Context(), r.config, authz.SystemClock()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.run.Cancel)
	root := filepath.Join(dir, "reports")
	r.guard, err = netguard.Open(r.run, root)
	if errors.Is(err, store.ErrFilesystem) {
		t.Skipf("no qualified filesystem here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.guard.Close)
	r.ledger = filepath.Join(root, r.run.RunID(), "audit.jsonl")
	return r
}

// resolutions is the plan cut to one check per target, which is what these tests
// are about; the whole catalogue is exercised by TestOneImplementedCheckIsNotSuccess.
func resolutions(run *authz.Run) []planner.Check {
	return slices.DeleteFunc(planner.Build(run).Checks, func(c planner.Check) bool { return c.ID != "dns.resolution" })
}

// query asks the silent resolver, so it is in flight until something stops it.
type query struct {
	guard  *netguard.Guard
	before func()
}

func (query) Version() string                 { return "1" }
func (query) Operations(name string) []string { return []string{"dns:" + name + ":A"} }
func (q query) Run(ctx context.Context, h netguard.Handle, name string) (engine.Result, error) {
	if q.before != nil {
		q.before()
	}
	_, err := q.guard.Query(ctx, h, name, "A")
	return engine.Result{State: "UNKNOWN"}, err
}

func (r *real) audit(ctx context.Context, before func()) (engine.Results, error) {
	s := &engine.Supervisor{Guard: r.guard, Concurrency: 1, CheckTimeout: 20 * time.Second,
		Checks: map[string]engine.Check{"dns.resolution": query{r.guard, before}}}
	return s.Run(ctx, resolutions(r.run))
}

func states(r engine.Results) []string {
	var out []string
	for _, c := range r.Checks {
		out = append(out, string(c.State)+" "+c.Reason)
	}
	return out
}

// AT-03, AT-22, N37: whatever ends the run, the check in flight is interrupted
// within a second, nothing more starts and nothing more is sent.
func TestRunEndingStopsTheAudit(t *testing.T) {
	stopped := []string{"ERROR cancelled", "SKIPPED cancelled", "SKIPPED cancelled"}
	for _, how := range []string{"cancelled", "revoked", "expired"} {
		t.Run(how, func(t *testing.T) {
			notAfter := time.Now().Add(time.Hour)
			if how == "expired" {
				notAfter = time.Now().Add(3 * time.Second).Truncate(time.Second)
			}
			r := open(t, notAfter)
			before := runtime.NumGoroutine()
			end := notAfter
			switch how {
			case "cancelled":
				end = time.Now().Add(300 * time.Millisecond)
				defer time.AfterFunc(300*time.Millisecond, r.run.Cancel).Stop()
			case "revoked":
				end = time.Now().Add(300 * time.Millisecond)
				defer time.AfterFunc(300*time.Millisecond, func() { _ = os.WriteFile(r.config, []byte("changed"), 0o600) }).Stop()
			}
			got, err := r.audit(r.run.Context(), nil)
			late := time.Since(end)
			if err != nil || !got.Aborted || !slices.Equal(states(got), stopped) || late < 0 || late > time.Second {
				t.Fatalf("%v aborted=%v %v, %v after the run stopped", err, got.Aborted, states(got), late)
			}
			time.Sleep(200 * time.Millisecond)
			if n := r.queries.Load(); n != 1 {
				t.Errorf("%d queries", n)
			}
			for i := 0; runtime.NumGoroutine() > before && i < 100; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if n := runtime.NumGoroutine() - before; n > 0 {
				t.Errorf("%d goroutines left", n)
			}
		})
	}
}

// The real ledger becoming unable to grow: nothing is sent and the run aborts.
func TestStorageFailureAbortsTheAudit(t *testing.T) {
	signal.Ignore(syscall.SIGXFSZ)
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	restore := func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) }
	defer restore()
	r := open(t, time.Now().Add(time.Hour))
	got, err := r.audit(r.run.Context(), func() {
		info, err := os.Stat(r.ledger)
		if err == nil {
			err = unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: uint64(info.Size()), Max: old.Max})
		}
		if err != nil {
			t.Error(err)
		}
	})
	restore()
	// Since IG-M1D-F04 the failure is seen at once, so the first check is cut
	// short (failed or cancelled, depending on which the supervisor sees first)
	// and the others are never started or refused by the guard.
	ok := len(got.Checks) == 3 && strings.HasPrefix(states(got)[0], "ERROR ")
	for _, s := range states(got)[1:] {
		ok = ok && (s == "ERROR guard" || s == "SKIPPED cancelled")
	}
	if err != nil || !got.Aborted || !ok || r.queries.Load() != 0 {
		t.Fatalf("%v aborted=%v %v queries=%d", err, got.Aborted, states(got), r.queries.Load())
	}
}

// disobedient asks for what its handle does not grant and claims a pass anyway.
type disobedient struct{ query }

func (d disobedient) Run(ctx context.Context, h netguard.Handle, name string) (engine.Result, error) {
	_, _ = d.guard.Query(ctx, h, name, "MX")
	return engine.Result{State: "PASS"}, nil
}

// ADR-0011: a refusal fails the check, whatever the check says (M1D-R01).
func TestRefusedUseOfAHandleFailsTheCheck(t *testing.T) {
	r := open(t, time.Now().Add(time.Hour))
	s := &engine.Supervisor{Guard: r.guard, Concurrency: 1, CheckTimeout: 20 * time.Second,
		Checks: map[string]engine.Check{"dns.resolution": disobedient{query{guard: r.guard}}}}
	got, err := s.Run(r.run.Context(), resolutions(r.run))
	want := []string{"ERROR refused", "ERROR refused", "ERROR refused"}
	if err != nil || got.Aborted || !slices.Equal(states(got), want) || r.queries.Load() != 0 {
		t.Fatalf("%v aborted=%v %v queries=%d", err, got.Aborted, states(got), r.queries.Load())
	}
}

// lateStorageFailure makes the ledger unable to grow while its check is in
// flight, then waits as a check would for an answer, and claims a pass.
type lateStorageFailure struct {
	guard *netguard.Guard
	fail  func()
	wait  time.Duration
}

func (lateStorageFailure) Version() string                 { return "1" }
func (lateStorageFailure) Operations(name string) []string { return []string{"dns:" + name + ":A"} }
func (l lateStorageFailure) Run(ctx context.Context, h netguard.Handle, name string) (engine.Result, error) {
	l.fail()
	_, _ = l.guard.Query(ctx, h, name, "A") // its audit record cannot be written
	select {
	case <-ctx.Done():
	case <-time.After(l.wait):
	}
	return engine.Result{State: "PASS"}, nil
}

// IG-M1D-F04: a storage failure reaches the supervisor at once, even when no
// further handle will be issued, and no check that returns PASS afterwards is
// believed.
func TestStorageFailureDuringTheLastActiveChecksStopsThemAtOnce(t *testing.T) {
	signal.Ignore(syscall.SIGXFSZ)
	for _, concurrency := range []int{1, 3} {
		var old unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
		restore := func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) }
		r := open(t, time.Now().Add(time.Hour))
		var once sync.Once
		fail := func() {
			once.Do(func() {
				info, err := os.Stat(r.ledger)
				if err == nil {
					err = unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: uint64(info.Size()), Max: old.Max})
				}
				if err != nil {
					t.Error(err)
				}
			})
		}
		plan := resolutions(r.run)
		s := &engine.Supervisor{Guard: r.guard, Concurrency: concurrency, CheckTimeout: 20 * time.Second,
			Checks: map[string]engine.Check{"dns.resolution": lateStorageFailure{r.guard, fail, 5 * time.Second}}}
		if concurrency == 1 {
			plan = plan[:1] // the last, and only, active check
		}
		start := time.Now()
		got, err := s.Run(r.run.Context(), plan)
		took := time.Since(start)
		restore()
		if err != nil || !got.Aborted || took > 2*time.Second {
			t.Errorf("concurrency %d: err=%v aborted=%v after %v: %v", concurrency, err, got.Aborted, took, states(got))
		}
		for _, c := range got.Checks {
			if c.State == "PASS" {
				t.Errorf("concurrency %d: a PASS after the storage failure: %v", concurrency, states(got))
			}
		}
		if engine.Summarise(got).Execution == "complete" {
			t.Errorf("concurrency %d: reported complete", concurrency)
		}
	}
}

// results of a finished audit of the real plan, as the CLI would hand them over.
func finished(r *real, state findings.State, aborted bool) findings.Report {
	var got engine.Results
	for _, p := range resolutions(r.run) {
		reason := ""
		if state == findings.Error {
			reason = "failed"
		}
		c := findings.Check{ID: p.ID, Target: p.Target, Mandatory: p.Mandatory, State: state, Reason: reason, Version: "1"}
		if findings.Verdict(state) {
			c.EndpointCoverage = findings.Unverified
			c.Completeness, c.Observations = findings.Complete, []findings.Observation{{ID: p.Target, Status: findings.Observed}}
		}
		got.Checks = append(got.Checks, c)
	}
	got.Aborted = aborted
	rep, _ := engine.Assemble(r.run, got, "test", "linux/amd64", time.Now(), time.Now())
	return rep
}

// IG-M1D-R1-01: the storage observes the assessment context itself. The moment
// it is cancelled, nothing but an aborted report can be published, whether the
// report says complete or incomplete, and nothing has to forward the
// cancellation first.
func TestStorageSeesTheAssessmentContextCancelledAtOnce(t *testing.T) {
	for _, kind := range []string{"complete", "incomplete"} {
		r := open(t, time.Now().Add(time.Hour))
		r.guard.Close()
		a := netguard.Begin(r.run, time.Hour)
		cancel := a.Cancel
		g, err := netguard.OpenIn(a, filepath.Join(filepath.Dir(r.ledger), "..", "second"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		cancel() // nothing else: no run.Cancel, no waiting
		rep := finished(r, findings.Pass, false)
		if kind == "incomplete" {
			rep = finished(r, findings.Error, false)
		}
		if rep.Execution != kind {
			t.Fatalf("built a %s report, wanted %s", rep.Execution, kind)
		}
		if _, err := g.Publish(rep); !errors.Is(err, store.ErrNotComplete) {
			t.Errorf("%s report after cancellation: %v", kind, err)
		}
		if _, err := g.Publish(finished(r, findings.Pass, true)); err != nil {
			t.Errorf("aborted report after the refusal: %v", err)
		}
	}
}

// Authorization expiry at publication: only an aborted report may be published
// (explicit expiry regression requested by the reviewer).
func TestExpiryBeforePublicationAllowsOnlyAnAbortedReport(t *testing.T) {
	for _, kind := range []string{"complete", "incomplete"} {
		r := open(t, time.Now().Add(1500*time.Millisecond))
		<-r.run.Context().Done() // the grant has expired: wait for it, do not sleep
		rep := finished(r, findings.Pass, false)
		if kind == "incomplete" {
			rep = finished(r, findings.Error, false)
		}
		if _, err := r.guard.Publish(rep); !errors.Is(err, store.ErrNotComplete) {
			t.Errorf("%s report after expiry: %v", kind, err)
		}
		if _, err := r.guard.Publish(finished(r, findings.Pass, true)); err != nil {
			t.Errorf("aborted report after expiry: %v", err)
		}
	}
}

// IG-M1D-F05: a guard is opened only under an assessment made from its run, so
// the run's expiry or revocation always reaches the storage, and there is no way
// to give it an unrelated context.
func TestAssessmentKeepsTheRunLifecycleAndRefusesAnythingElse(t *testing.T) {
	r := open(t, time.Now().Add(time.Hour))
	r.guard.Close()
	root := filepath.Join(filepath.Dir(r.ledger), "..", "third")
	for _, bad := range []*netguard.Assessment{nil, {}} {
		func() {
			// it must be refused with an error; a panic is a failure that says so
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("an assessment not made by Begin was used and panicked: %v", p)
				}
			}()
			if _, err := netguard.OpenIn(bad, root); !errors.Is(err, netguard.ErrAssessment) {
				t.Errorf("an assessment not made by Begin: %v", err)
			}
		}()
	}
	a := netguard.Begin(r.run, time.Hour)
	defer a.Cancel()
	g, err := netguard.OpenIn(a, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	r.run.Cancel() // the authorization ends, and the assessment was not cancelled
	if a.Context().Err() == nil {
		t.Fatal("the assessment outlived its run")
	}
	if _, err := g.Publish(finished(r, findings.Pass, false)); !errors.Is(err, store.ErrNotComplete) {
		t.Errorf("a complete report after the run ended: %v", err)
	}
}

// resolves asks the guard to resolve its asset and claims whatever it is told.
type resolves struct {
	guard *netguard.Guard
	claim []string // members it says it observed
	ask   bool
}

func (resolves) Version() string { return "1" }
func (resolves) Operations(name string) []string {
	return []string{"dns:" + name + ":A", "dns:" + name + ":AAAA"}
}
func (c resolves) Run(ctx context.Context, h netguard.Handle, name string) (engine.Result, error) {
	var obs []findings.Observation
	for _, m := range c.claim {
		obs = append(obs, findings.Observation{ID: strings.ReplaceAll(m, "NAME", name), Status: findings.Observed})
	}
	if c.ask {
		if _, err := c.guard.Resolve(ctx, h); err != nil {
			return engine.Result{}, err
		}
	}
	return engine.Result{State: findings.Pass, Observations: obs}, nil
}

// P11, IG-M2-P9-H01: with a real guard, what the check did decides, not what it says.
func TestTheGuardsEvidenceDecidesWhetherARealCheckIsComplete(t *testing.T) {
	for name, c := range map[string]struct {
		check        resolves
		state        findings.State
		completeness string
		endpoints    string
	}{
		"resolved and said so":   {resolves{claim: []string{"dns:NAME:A", "dns:NAME:AAAA"}, ask: true}, findings.Pass, "complete", "unverified"}, // queries are not endpoints (F0)
		"said so without asking": {resolves{claim: []string{"dns:NAME:A", "dns:NAME:AAAA"}}, findings.Unknown, "partial", "unverified"},
		"asked, said nothing":    {resolves{ask: true}, findings.Error, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := open(t, time.Now().Add(time.Hour))
			answer := func(q *dns.Msg) *dns.Msg {
				m := new(dns.Msg).SetReply(q)
				if q.Question[0].Qtype == dns.TypeA {
					m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{10, 0, 0, 5}}}
				}
				return m
			}
			r.answer.Store(&answer)
			c.check.guard = r.guard
			s := &engine.Supervisor{Guard: r.guard, Concurrency: 1, CheckTimeout: 20 * time.Second,
				Checks: map[string]engine.Check{"dns.resolution": c.check},
				Expect: func(p planner.Check) *engine.Scope {
					return &engine.Scope{Expected: []string{"dns:" + p.Target + ":A", "dns:" + p.Target + ":AAAA"}, PopulationKnown: true}
				}}
			got, err := s.Run(r.run.Context(), resolutions(r.run))
			if err != nil || len(got.Checks) != 3 {
				t.Fatal(err, got.Checks)
			}
			for _, ch := range got.Checks {
				if ch.State != c.state || ch.Completeness != c.completeness || ch.EndpointCoverage != c.endpoints {
					t.Errorf("%+v", ch)
				}
			}
		})
	}
}
