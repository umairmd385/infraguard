package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var unpaced = rates{dns: 1e6, tcp: 1e6, tcpEach: 1e6, http: 1e6, httpEach: 1e6}

// slack allows for timer granularity when comparing gaps.
const slack = 5 * time.Millisecond

func TestRatesAreNeverExceededByConcurrentWaiters(t *testing.T) {
	var p pacer
	var mu sync.Mutex
	var released []time.Time
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sent, err := p.wait(context.Background(), limit{"k", 20})
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			released = append(released, time.Now())
			mu.Unlock()
			sent()
		}()
	}
	wg.Wait()
	slices.SortFunc(released, time.Time.Compare)
	for i := 1; i < len(released); i++ {
		if gap := released[i].Sub(released[i-1]); gap < 50*time.Millisecond-slack {
			t.Errorf("gap %v", gap)
		}
	}
}

func TestEveryLimitNamedMustAllow(t *testing.T) {
	var p pacer
	ctx := context.Background()
	start := time.Now()
	send := func(limits ...limit) {
		sent, err := p.wait(ctx, limits...)
		if err != nil {
			t.Fatal(err)
		}
		sent()
	}
	send(limit{"global", 1000}, limit{"ip", 5})
	send(limit{"global", 1000}, limit{"other ip", 5})
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("unrelated destinations waited %v", d)
	}
	send(limit{"global", 1000}, limit{"ip", 5})
	if d := time.Since(start); d < 200*time.Millisecond-slack {
		t.Errorf("shared destination waited only %v", d)
	}
}

func TestDNSRateIsHeldAndWaitingSendsNothingWhenStopped(t *testing.T) {
	s, g, _, h := resolving(t)
	s.set(zone(nil))
	g.rates.dns = 5
	start := time.Now()
	for _, typ := range []string{"A", "AAAA"} {
		if _, err := g.Query(context.Background(), h, app, typ); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 200*time.Millisecond-slack {
		t.Errorf("two queries in %v", d)
	}
	for name, stop := range map[string]func(*Guard, context.CancelFunc){
		"caller": func(_ *Guard, c context.CancelFunc) { c() },
		"run":    func(g *Guard, _ context.CancelFunc) { g.run.Cancel() },
		"guard":  func(g *Guard, _ context.CancelFunc) { g.Close() },
	} {
		s, g, _, h := resolving(t)
		s.set(zone(nil))
		g.rates.dns = 1
		if _, err := query(g, h); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, func() { stop(g, cancel) })
		start := time.Now()
		_, err := g.Query(ctx, h, app, "AAAA")
		if err == nil || time.Since(start) > 500*time.Millisecond || s.queries.Load() != 1 {
			t.Errorf("%s: %v after %v, %d queries", name, err, time.Since(start), s.queries.Load())
		}
		cancel()
	}
}

func TestConnectionAndRequestRatesHoldAcrossHandlesAndNames(t *testing.T) { // AT-12
	for name, set := range map[string]func(*rates){
		"tcp global":    func(r *rates) { r.tcp = 4 },
		"tcp per name":  func(r *rates) { r.tcpEach = 4 },
		"http global":   func(r *rates) { r.http = 4 },
		"http per name": func(r *rates) { r.httpEach = 4 },
	} {
		s := newTarget(t, 1, reply(ok))
		g, _, first := reaching(t, s)
		set(&g.rates)
		start := time.Now()
		for _, h := range []Handle{first, issue(t, g, "http.response", webOps...)} {
			if _, err := get(g, h); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if d := time.Since(start); d < 250*time.Millisecond-slack {
			t.Errorf("%s: two in %v", name, d)
		}
	}
	// A fresh handle does not refill the per-target allowance.
	s := newTarget(t, 1, reply(ok))
	g, _, h := reaching(t, s)
	g.maxRequests = 1
	_, err1 := get(g, h)
	_, err2 := get(g, issue(t, g, "http.response", webOps...))
	if err1 != nil || !errors.Is(err2, ErrTargetBudget) {
		t.Fatal(err1, err2)
	}
}

func TestNamesSharingAnAddressShareItsRate(t *testing.T) {
	const other = "other.example.com"
	s := newTarget(t, 1, reply(ok))
	g, _, h := reaching(t, s)
	d := newServer(t)
	d.set(zone(map[string][]string{
		app + ". A": {app + ". 60 IN A 127.0.0.1"}, other + ". A": {other + ". 60 IN A 127.0.0.1"},
	}))
	g.resolver = netip.MustParseAddrPort(d.addr)
	h2, err := g.Issue("http.response", other, "dns:"+other+":A", "dns:"+other+":AAAA", "tcp:443", "tls", "http:GET")
	if err != nil {
		t.Fatal(err)
	}
	g.rates.tcpEach = 4
	start := time.Now()
	for _, h := range []Handle{h, h2} {
		if _, err := get(g, h); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 250*time.Millisecond-slack {
		t.Errorf("two names, one address, in %v", d)
	}
}

func TestProductionRatesComeFromTheRun(t *testing.T) {
	run, _ := newRun(t, withResolver(unusedResolver))
	old := createStore
	t.Cleanup(func() { createStore = old })
	createStore = func(parent context.Context, _, _ string) (ledger, error) {
		ctx, cancel := context.WithCancel(parent)
		return &fakeStore{ctx: ctx, cancel: cancel}, nil
	}
	g, err := Open(run, "unused")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if want := (rates{dns: 5, tcp: 2, tcpEach: 1, http: 2, httpEach: 1}); g.rates != want {
		t.Fatalf("%+v", g.rates)
	}
}

// Time passes while waiting: authorization is checked again afterwards.
func TestBudgetRechecksAuthorizationAfterWaiting(t *testing.T) {
	g, _, _, path := newGuard(t)
	if err := os.WriteFile(path, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.budget(context.Background(), limit{"k", 1}); err == nil {
		t.Fatal("a revoked run was allowed to proceed")
	}
}

// The rate is of what leaves, so a slow audit write before one send must not
// bring the next send closer than the interval.
func TestSlowAuditWritesCannotBunchWhatIsSent(t *testing.T) {
	slowFirst := func(field string) func(map[string]string) {
		var once sync.Once
		return func(data map[string]string) {
			if data[field] != "" && data["outcome"] == "" {
				once.Do(func() { time.Sleep(150 * time.Millisecond) })
			}
		}
	}
	s, g, fs, h := resolving(t)
	var arrived []time.Time
	var amu sync.Mutex
	s.set(func(q *dns.Msg, _ bool) [][]byte {
		amu.Lock()
		defer amu.Unlock()
		arrived = append(arrived, time.Now())
		return [][]byte{pack(message(q))}
	})
	g.rates.dns, fs.slow = 5, slowFirst("transport")
	for _, typ := range []string{"A", "AAAA"} {
		if _, err := g.Query(context.Background(), h, app, typ); err != nil {
			t.Fatal(err)
		}
	}
	amu.Lock()
	defer amu.Unlock()
	if gap := arrived[1].Sub(arrived[0]); gap < 200*time.Millisecond-slack {
		t.Errorf("queries %v apart", gap)
	}

	var accepted []time.Time
	var mu sync.Mutex
	web := newTarget(t, 1, func(c net.Conn) {
		mu.Lock()
		accepted = append(accepted, time.Now())
		mu.Unlock()
		reply(ok)(c)
	})
	g, fs, h = reaching(t, web)
	g.rates.tcp, fs.slow = 5, slowFirst("address")
	for range 2 {
		if _, err := get(g, h); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if gap := accepted[1].Sub(accepted[0]); gap < 200*time.Millisecond-slack {
		t.Errorf("connections %v apart", gap)
	}
}
