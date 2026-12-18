package netguard

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
)

// P3: an HTTPS request is three audited actions (TCP connection, TLS handshake,
// HTTP request), each with an intent and an outcome under one action identifier.

// actions are the action records, in ledger order, as "action:phase".
func actions(f *fakeStore) (steps []string, records []map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.logged {
		if r["action"] == "" {
			continue
		}
		phase := r["outcome"]
		if phase == "" {
			phase = "intent"
		}
		steps = append(steps, r["action"]+":"+phase)
		records = append(records, r)
	}
	return steps, records
}

// checkRecords holds for every action record whatever happened (P3-I04, I08).
func checkRecords(t *testing.T, records []map[string]string) {
	t.Helper()
	fields := []string{"_type", "check", "asset", "address", "transport", "action", "action_id", "connection", "outcome", "status"}
	outcomes := map[string][]string{
		"tcp":  {"connected", "failed", "timeout", "cancelled", "not-sent"},
		"tls":  {"verified", "unverified", "untrusted", "failed", "timeout", "cancelled", "not-sent"},
		"http": {"response", "invalid", "incomplete", "failed", "timeout", "cancelled", "not-sent"},
	}
	intents, closed, kind := map[string]bool{}, map[string]bool{}, map[string]string{}
	for _, r := range records {
		for k, v := range r {
			if !slices.Contains(fields, k) || len(v) > 128 {
				t.Errorf("unapproved or unbounded field %s=%q", k, v)
			}
		}
		id := r["action_id"]
		if r["_type"] != "connection" || id == "" {
			t.Errorf("record without identity: %v", r)
		}
		if r["outcome"] == "" {
			if intents[id] {
				t.Errorf("identifier %s used for two intents", id)
			}
			intents[id], kind[id] = true, r["action"]
			if c := r["connection"]; r["action"] != "tcp" && kind[c] != "tcp" {
				t.Errorf("%s %s does not name its TCP connection: %q", r["action"], id, c)
			}
			continue
		}
		if !intents[id] || closed[id] || kind[id] != r["action"] {
			t.Errorf("outcome without its own single earlier intent: %v", r)
		}
		closed[id] = true
		if !slices.Contains(outcomes[r["action"]], r["outcome"]) {
			t.Errorf("unapproved outcome: %v", r)
		}
	}
}

var wholeRequest = []string{"tcp:intent", "tcp:connected", "tls:intent", "tls:verified", "http:intent", "http:response"}

func TestRequestIsThreeAuditedActions(t *testing.T) {
	secret := "HTTP/1.1 200 OK\r\nServer: fixture-secret\r\nSet-Cookie: session=fixture-secret\r\nContent-Length: 14\r\n\r\nfixture-secret"
	s := newTarget(t, 1, reply(secret))
	g, fs, h := reaching(t, s)
	if _, err := get(g, h); err != nil {
		t.Fatal(err)
	}
	steps, records := actions(fs)
	if !slices.Equal(steps, wholeRequest) {
		t.Fatalf("%v", steps)
	}
	checkRecords(t, records)
	if records[5]["status"] != "200" || records[2]["connection"] != records[0]["action_id"] || records[4]["connection"] != records[0]["action_id"] {
		t.Errorf("%v", records)
	}
	for _, r := range fs.logged {
		for k, v := range r {
			if strings.Contains(v, "fixture") {
				t.Errorf("remote content in the ledger: %s=%q", k, v)
			}
		}
	}
}

func TestHandshakeOnlyRecordsVerificationAndSendsNothing(t *testing.T) {
	requireIsolatedFixture(t)
	for name, c := range map[string]struct {
		roots   func(*target) *x509.CertPool
		outcome string
	}{
		"trusted":   {func(s *target) *x509.CertPool { return s.roots }, "verified"},
		"untrusted": {func(*target) *x509.CertPool { return x509.NewCertPool() }, "unverified"},
	} {
		s := newTarget(t, 1, reply(ok))
		g, fs, h := reaching(t, s)
		g.roots = c.roots(s)
		if _, err := g.Handshake(context.Background(), h, loopback); err != nil {
			t.Fatal(name, err)
		}
		steps, records := actions(fs)
		if want := []string{"tcp:intent", "tcp:connected", "tls:intent", "tls:" + c.outcome}; !slices.Equal(steps, want) {
			t.Errorf("%s: %v", name, steps)
		}
		checkRecords(t, records)
		if got := s.requests(); strings.Contains(got, "GET") {
			t.Errorf("%s: application data sent: %q", name, got)
		}
	}
}

// P3-I07: a failed verification forbids any HTTP application data.
func TestUnverifiedPeerEndsAtTheHandshake(t *testing.T) {
	s := newTarget(t, 1, reply(ok))
	g, fs, h := reaching(t, s)
	requireIsolatedFixture(t)
	g.roots = x509.NewCertPool()
	if _, err := get(g, h); !errors.Is(err, ErrUntrusted) {
		t.Fatal(err)
	}
	steps, records := actions(fs)
	if want := []string{"tcp:intent", "tcp:connected", "tls:intent", "tls:untrusted"}; !slices.Equal(steps, want) {
		t.Fatalf("%v", steps)
	}
	checkRecords(t, records)
	if got := s.requests(); strings.Contains(got, "GET") {
		t.Fatalf("application data sent: %q", got)
	}
}

// P3-I02, I03, I05: if the intent or the outcome of any action cannot be
// recorded, nothing further leaves: not the next step, not a later operation.
// The injected error is one that does not by itself end the storage.
func TestAuditFailureStopsEveryLaterAction(t *testing.T) {
	for name, c := range map[string]struct {
		action, phase     string
		connections, gets int // what had already left
		steps             int // action records accepted before the failure
	}{
		"tcp intent":   {"tcp", "intent", 0, 0, 0},
		"tcp outcome":  {"tcp", "outcome", 1, 0, 1},
		"tls intent":   {"tls", "intent", 1, 0, 2},
		"tls outcome":  {"tls", "outcome", 1, 0, 3},
		"http intent":  {"http", "intent", 1, 0, 4},
		"http outcome": {"http", "outcome", 1, 1, 5},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTarget(t, 1, reply(ok))
			g, fs, h := reaching(t, s)
			fs.failOn = func(_ string, data map[string]string) error {
				if data["action"] == c.action && (data["outcome"] == "") == (c.phase == "intent") {
					return audit.ErrRecord
				}
				return nil
			}
			got, err := get(g, h)
			if !errors.Is(err, audit.ErrRecord) || got.Status != 0 {
				t.Fatalf("%+v %v", got, err)
			}
			steps, _ := actions(fs)
			if !slices.Equal(steps, wholeRequest[:c.steps]) {
				t.Errorf("records: %v, want %v", steps, wholeRequest[:c.steps])
			}
			// the failure is not repeated; the guard itself must stay stopped
			fs.mu.Lock()
			fs.failOn = nil
			fs.mu.Unlock()
			if _, err := get(g, h); !errors.Is(err, audit.ErrRecord) {
				t.Errorf("a later request: %v", err)
			}
			if _, err := g.Handshake(context.Background(), h, loopback); err == nil {
				t.Error("a later handshake ran")
			}
			if _, err := g.Query(context.Background(), h, app, "A"); err == nil {
				t.Error("a later query ran")
			}
			if _, err := g.Issue("http.response", app, webOps...); err == nil {
				t.Error("a new handle was issued")
			}
			select {
			case <-g.Ended():
			default:
				t.Error("the guard does not report that it ended")
			}
			time.Sleep(200 * time.Millisecond)
			if int(s.accepted.Load()) != c.connections || strings.Count(s.requests(), "GET ") != c.gets {
				t.Errorf("%d connections and %q sent", s.accepted.Load(), s.requests())
			}
		})
	}
}

const shortOperation = "dns_timeout: 1s, operation_timeout: 1s"

// endings drives each action to each way it can end.
func TestEveryEndingOfEveryActionIsRecorded(t *testing.T) {
	requireIsolatedFixture(t)
	stall := func(c net.Conn) { _, _ = c.Read(make([]byte, 1)); _, _ = io.Copy(io.Discard, c) }
	for name, c := range map[string]struct {
		serve  func(net.Conn)
		silent bool // the listener never speaks TLS
		cancel time.Duration
		broken func(*Guard)
		want   []string
	}{
		"tls timeout":    {silent: true, want: []string{"tcp:connected", "tls:timeout"}},
		"tls cancelled":  {silent: true, cancel: 200 * time.Millisecond, want: []string{"tcp:connected", "tls:cancelled"}},
		"http timeout":   {serve: stall, want: []string{"tls:verified", "http:timeout"}},
		"http cancelled": {serve: stall, cancel: 500 * time.Millisecond, want: []string{"tls:verified", "http:cancelled"}},
		"http invalid":   {serve: reply("nonsense\r\n\r\n"), want: []string{"tls:verified", "http:invalid"}},
		"tcp failed":     {broken: func(g *Guard) { g.port = 1 }, want: []string{"tcp:intent", "tcp:failed"}},
	} {
		t.Run(name, func(t *testing.T) {
			requireIsolatedFixture(t)
			serve := c.serve
			if serve == nil {
				serve = reply(ok)
			}
			s := newTarget(t, 1, serve)
			d := newServer(t)
			d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
			g, fs, _, _ := newGuardFor(t, strings.Replace(withResolver(d.addr), "dns_timeout: 1s", shortOperation, 1))
			g.permit = func([]netip.Addr) bool { return true }
			g.port, g.roots = s.port, s.roots
			if c.silent {
				g.port = newSilent(t).port
			}
			if c.broken != nil {
				c.broken(g)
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
			if len(steps) < 2 || !slices.Equal(steps[len(steps)-1:], c.want[1:]) || !slices.Contains(steps, c.want[0]) {
				t.Errorf("%v, want ... %v", steps, c.want)
			}
		})
	}
}

// Authority that ends after an intent was recorded: the action does not happen
// and its outcome says so.
func TestAuthorityEndingBetweenStepsIsRecordedAsNotSent(t *testing.T) {
	for _, action := range []string{"tcp", "tls", "http"} {
		t.Run(action, func(t *testing.T) {
			s := newTarget(t, 1, reply(ok))
			g, fs, h := reaching(t, s)
			var once sync.Once
			fs.slow = func(data map[string]string) {
				if data["action"] == action && data["outcome"] == "" {
					once.Do(func() { g.Release(h) })
				}
			}
			if _, err := get(g, h); !errors.Is(err, ErrRefused) {
				t.Fatal(err)
			}
			steps, records := actions(fs)
			checkRecords(t, records)
			if len(steps) == 0 || steps[len(steps)-1] != action+":not-sent" {
				t.Fatalf("%v", steps)
			}
			if got := s.requests(); strings.Contains(got, "GET") {
				t.Fatalf("sent %q", got)
			}
		})
	}
}

// P3-I09
func TestConcurrentActionsKeepTheirOwnIdentifiers(t *testing.T) {
	s := newTarget(t, 1, reply(ok))
	g, fs, h := reaching(t, s)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := get(g, h); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	steps, records := actions(fs)
	checkRecords(t, records)
	ids, tcp := map[string]int{}, map[string][]string{}
	for _, r := range records {
		ids[r["action_id"]]++
		if r["action"] != "tcp" && r["outcome"] == "" {
			tcp[r["connection"]] = append(tcp[r["connection"]], r["action"])
		}
	}
	if len(steps) != 48 || len(ids) != 24 || len(tcp) != 8 {
		t.Fatalf("%d records, %d identifiers, %d connections", len(steps), len(ids), len(tcp))
	}
	for id, n := range ids {
		if n != 2 {
			t.Errorf("%s appears %d times", id, n)
		}
	}
	for c, followers := range tcp {
		if !slices.Equal(followers, []string{"tls", "http"}) {
			t.Errorf("connection %s was followed by %v", c, followers)
		}
	}
}

// The same when the action itself failed: the caller learns that the ledger
// failed, not merely that the connection or request did, and nothing follows.
func TestUnrecordableOutcomeOfAFailedActionStopsTheGuard(t *testing.T) {
	requireIsolatedFixture(t)
	for action, breakIt := range map[string]func(*Guard){
		"tcp":  func(g *Guard) { g.port = 1 },
		"tls":  func(g *Guard) { g.roots = x509.NewCertPool() },
		"http": nil,
	} {
		t.Run(action, func(t *testing.T) {
			s := newTarget(t, 1, reply("nonsense\r\n\r\n"))
			g, fs, h := reaching(t, s)
			if breakIt != nil {
				breakIt(g)
			}
			fs.failOn = func(_ string, data map[string]string) error {
				if data["action"] == action && data["outcome"] != "" {
					return audit.ErrRecord
				}
				return nil
			}
			if _, err := get(g, h); !errors.Is(err, audit.ErrRecord) {
				t.Fatal(err)
			}
			if steps, _ := actions(fs); len(steps) == 0 || steps[len(steps)-1] != action+":intent" {
				t.Errorf("%v", steps)
			}
			select {
			case <-g.Ended():
			default:
				t.Error("the guard did not stop")
			}
			if got := int(s.accepted.Load()); got > 1 {
				t.Errorf("%d connections: it was retried", got)
			}
		})
	}
}

// Two layers stop a run whose ledger fails: each step checks its own record, and
// the latch stops everything. Each would hide a fault in the other, so here the
// latch is disarmed (a latch already holding "no error" cannot be set) and every
// step has to stop the sequence by itself.
func TestEachStepStopsOnItsOwnUnrecordedAction(t *testing.T) {
	requireIsolatedFixture(t)
	for name, c := range map[string]struct {
		action, phase     string
		reply             string
		breakIt           func(*Guard)
		connections, gets int
	}{
		"dns intent":          {"dns", "intent", ok, nil, 0, 0},
		"tcp intent":          {"tcp", "intent", ok, nil, 0, 0},
		"tcp outcome":         {"tcp", "outcome", ok, nil, 1, 0},
		"tcp failed outcome":  {"tcp", "outcome", ok, func(g *Guard) { g.port = 1 }, 0, 0},
		"tls intent":          {"tls", "intent", ok, nil, 1, 0},
		"tls outcome":         {"tls", "outcome", ok, nil, 1, 0},
		"tls failed outcome":  {"tls", "outcome", ok, func(g *Guard) { g.roots = x509.NewCertPool() }, 1, 0},
		"http intent":         {"http", "intent", ok, nil, 1, 0},
		"http outcome":        {"http", "outcome", ok, nil, 1, 1},
		"http failed outcome": {"http", "outcome", "nonsense\r\n\r\n", nil, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTarget(t, 1, reply(c.reply))
			g, fs, h := reaching(t, s)
			var none error
			g.broken.Store(&none)
			if c.breakIt != nil {
				c.breakIt(g)
			}
			refused, after := false, 0
			fs.failOn = func(typ string, data map[string]string) error {
				if refused {
					after++
					return nil
				}
				kind := data["action"]
				if typ == "query" && data["transport"] != "" {
					kind = "dns"
				}
				if kind == c.action && (data["outcome"] == "") == (c.phase == "intent") {
					refused = true
					return audit.ErrRecord
				}
				return nil
			}
			got, err := get(g, h)
			if !refused || !errors.Is(err, audit.ErrRecord) || got.Status != 0 {
				t.Fatalf("refused=%v %+v %v", refused, got, err)
			}
			time.Sleep(200 * time.Millisecond)
			if after != 0 {
				t.Errorf("%d records were written after the one that failed", after)
			}
			if int(s.accepted.Load()) != c.connections || strings.Count(s.requests(), "GET ") != c.gets {
				t.Errorf("%d connections and %q sent", s.accepted.Load(), s.requests())
			}
		})
	}
}
