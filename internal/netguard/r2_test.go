package netguard

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// expire ages a handle without cancelling anything, as if its deadline passed
// before the context's timer had acted.
func expire(g *Guard, h Handle) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h.h.deadline = time.Now().Add(-time.Millisecond)
}

// IG-M1C-R1-01: the check before each send refuses an expired handle itself.
func TestNothingIsSentOnceAHandleExpiresDuringTheAuditWrite(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run("dns "+network, func(t *testing.T) {
			s := newServer(t)
			s.set(func(q *dns.Msg, tcp bool) [][]byte {
				m := message(q)
				m.Truncated = !tcp
				return [][]byte{pack(m)}
			})
			g, fs, _, _ := newGuardFor(t, withResolver(s.addr))
			h := issue(t, g, "http.response", askA)
			fs.slow = func(d map[string]string) {
				if d["transport"] == network && d["outcome"] == "" {
					expire(g, h)
				}
			}
			if _, err := query(g, h); !errors.Is(err, ErrRefused) || !errors.Is(h.Err(), ErrRefused) {
				t.Errorf("err=%v handle=%v", err, h.Err())
			}
			time.Sleep(100 * time.Millisecond)
			want := map[string]int32{"udp": 0, "tcp": 1}[network]
			if s.queries.Load() != want || s.accepts.Load() != 0 {
				t.Errorf("%d queries, want %d; %d connections", s.queries.Load(), want, s.accepts.Load())
			}
		})
	}
	for when, outcome := range map[string]string{"connect": "", "client hello": "connected"} {
		t.Run(when, func(t *testing.T) {
			s, g, fs, h, _ := handshaking(t)
			fs.slow = func(d map[string]string) {
				if d["address"] != "" && d["outcome"] == outcome {
					expire(g, h)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if _, err := g.Handshake(ctx, h, loopback); !errors.Is(err, ErrRefused) {
				t.Errorf("%v", err)
			}
			time.Sleep(100 * time.Millisecond)
			if n := s.bytes.Load(); n != 0 {
				t.Errorf("%d bytes sent", n)
			}
		})
	}
}

// IG-M1C-R1-02: a name has one alias, also when the alias is what was asked.
func TestDirectCNAMEQueryNeedsExactlyOneAlias(t *testing.T) {
	const one = app + ". 60 IN CNAME t.example.net."
	for name, c := range map[string]struct {
		records []string
		outcome string
	}{
		"one":       {[]string{one}, "answer"},
		"two":       {[]string{one, app + ". 60 IN CNAME u.example.net."}, "invalid"},
		"two cased": {[]string{one, "APP.example.com. 60 IN CNAME u.example.net."}, "invalid"},
	} {
		s := newServer(t)
		s.set(func(q *dns.Msg, _ bool) [][]byte { return [][]byte{pack(message(q, c.records...))} })
		g, fs, _, _ := newGuardFor(t, withResolver(s.addr))
		h := issue(t, g, "dns.resolution", "dns:"+app+":CNAME")
		var asked int32 = 1 // a valid answer is kept
		for range 2 {
			got, err := g.Query(context.Background(), h, app, "CNAME")
			if c.outcome == "answer" && (err != nil || len(got.Records) != 1) {
				t.Errorf("%s: %+v %v", name, got, err)
			}
			if c.outcome == "invalid" && !errors.Is(err, ErrDNS) {
				t.Errorf("%s: %+v %v", name, got, err)
			}
		}
		if c.outcome == "invalid" {
			asked = 2 // nothing kept
		}
		want := slices.Repeat([]string{c.outcome}, int(asked))
		if s.queries.Load() != asked || !slices.Equal(fs.results(), want) {
			t.Errorf("%s: %d queries, recorded %v", name, s.queries.Load(), fs.results())
		}
	}
}

// The same check refuses an operation that has already been cancelled.
func TestTheCheckBeforeSendingRefusesACancelledOperation(t *testing.T) {
	g, _, _, _ := newGuard(t)
	h := issue(t, g, "tls.protocols", "tcp:443")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.mayAct(ctx, h.h); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
