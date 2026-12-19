package dns

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

type fakeQuerier struct {
	resolve func(context.Context, netguard.Handle) (netguard.Resolution, error)
	answers map[string]netguard.Answer
	errs    map[string]error
	asked   []string
	allowed []string
}

func (f *fakeQuerier) Query(ctx context.Context, _ netguard.Handle, name, typ string) (netguard.Answer, error) {
	if err := ctx.Err(); err != nil {
		return netguard.Answer{}, err
	}
	op := "dns:" + name + ":" + typ
	f.asked = append(f.asked, op)
	if f.allowed != nil && !slices.Contains(f.allowed, op) {
		return netguard.Answer{}, netguard.ErrRefused
	}
	if err := f.errs[name+" "+typ]; err != nil {
		return netguard.Answer{}, err
	}
	if ans, ok := f.answers[name+" "+typ]; ok {
		return ans, nil
	}
	return netguard.Answer{Outcome: "nodata"}, nil
}

func (f *fakeQuerier) Resolve(ctx context.Context, h netguard.Handle) (netguard.Resolution, error) {
	if err := ctx.Err(); err != nil {
		return netguard.Resolution{}, err
	}
	if f.resolve != nil {
		return f.resolve(ctx, h)
	}
	return netguard.Resolution{}, netguard.ErrDNS
}

func TestResolutionStates(t *testing.T) {
	const target = "app.example.com"
	ip4 := netip.MustParseAddr("93.184.216.34")
	ip6 := netip.MustParseAddr("2606:4700::1")

	t.Run("pass both families", func(t *testing.T) {
		q := &fakeQuerier{resolve: func(context.Context, netguard.Handle) (netguard.Resolution, error) {
			return netguard.Resolution{
				Name:      target,
				A:         netguard.Family{Outcome: "answer", Count: 1},
				AAAA:      netguard.Family{Outcome: "answer", Count: 1},
				Addresses: []netip.Addr{ip4, ip6},
			}, nil
		}}
		res, err := NewResolution(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass || len(res.Findings) != 0 || len(res.Observations) != 2 {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("address family mismatch is info warning", func(t *testing.T) {
		for name, r := range map[string]netguard.Resolution{
			"v4 only": {
				Name: target, A: netguard.Family{Outcome: "answer", Count: 1}, AAAA: netguard.Family{Outcome: "nodata"},
				Addresses: []netip.Addr{ip4},
			},
			"v6 only": {
				Name: target, A: netguard.Family{Outcome: "nodata"}, AAAA: netguard.Family{Outcome: "answer", Count: 1},
				Addresses: []netip.Addr{ip6},
			},
		} {
			q := &fakeQuerier{resolve: func(context.Context, netguard.Handle) (netguard.Resolution, error) { return r, nil }}
			res, err := NewResolution(q).Run(context.Background(), netguard.Handle{}, target)
			if err != nil || res.State != findings.Warning || len(res.Findings) != 1 ||
				res.Findings[0].Key != "address-family-mismatch" || res.Findings[0].Severity != "info" {
				t.Errorf("%s: %+v %v", name, res, err)
			}
		}
	})

	t.Run("no-address on nxdomain and nodata", func(t *testing.T) {
		for _, outcome := range []string{"nxdomain", "nodata"} {
			q := &fakeQuerier{resolve: func(context.Context, netguard.Handle) (netguard.Resolution, error) {
				return netguard.Resolution{
					Name: target,
					A:    netguard.Family{Outcome: outcome},
					AAAA: netguard.Family{Outcome: outcome},
				}, nil
			}}
			res, err := NewResolution(q).Run(context.Background(), netguard.Handle{}, target)
			if err != nil || res.State != findings.Warning || len(res.Findings) != 1 ||
				res.Findings[0].Key != "no-address" || res.Findings[0].Severity != "low" {
				t.Errorf("%s: %+v %v", outcome, res, err)
			}
			if !strings.Contains(res.Findings[0].Evidence[0].Data["value"], outcome) {
				t.Errorf("%s: evidence missing outcome: %+v", outcome, res.Findings[0].Evidence)
			}
		}
	})

	t.Run("dangling alias is candidate warning", func(t *testing.T) {
		q := &fakeQuerier{resolve: func(context.Context, netguard.Handle) (netguard.Resolution, error) {
			return netguard.Resolution{
				Name:    target,
				A:       netguard.Family{Outcome: "nxdomain"},
				AAAA:    netguard.Family{Outcome: "nxdomain"},
				Aliases: []string{"dead.provider.example"},
			}, nil
		}}
		res, err := NewResolution(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || len(res.Findings) != 1 ||
			res.Findings[0].Key != "dangling-alias" || res.Findings[0].Severity != "medium" ||
			res.Findings[0].Confidence != "medium" {
			t.Fatalf("%+v %v", res, err)
		}
		if strings.Contains(strings.ToLower(res.Findings[0].Title), "confirmed") {
			t.Errorf("title overclaims takeover: %q", res.Findings[0].Title)
		}
	})

	t.Run("blocked and conflicting and resolver errors", func(t *testing.T) {
		qBlocked := &fakeQuerier{resolve: func(context.Context, netguard.Handle) (netguard.Resolution, error) {
			return netguard.Resolution{
				Name:    target,
				A:       netguard.Family{Outcome: "answer", Count: 1},
				AAAA:    netguard.Family{Outcome: "nodata"},
				Blocked: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("127.0.0.1")},
			}, nil
		}}
		res, err := NewResolution(qBlocked).Run(context.Background(), netguard.Handle{}, target)
		if !errors.Is(err, netguard.ErrBlocked) || !strings.Contains(err.Error(), "private") ||
			!strings.Contains(err.Error(), "loopback") || len(res.Findings) != 0 {
			t.Fatalf("blocked: res=%+v err=%v", res, err)
		}

		qConflict := &fakeQuerier{resolve: func(context.Context, netguard.Handle) (netguard.Resolution, error) {
			return netguard.Resolution{
				Name:      target,
				A:         netguard.Family{Outcome: "answer", Count: 1},
				AAAA:      netguard.Family{Outcome: "nxdomain"},
				Addresses: []netip.Addr{ip4},
			}, nil
		}}
		if _, err := NewResolution(qConflict).Run(context.Background(), netguard.Handle{}, target); !errors.Is(err, netguard.ErrDNS) {
			t.Fatalf("conflict: got %v, want ErrDNS", err)
		}

		qBudget := &fakeQuerier{resolve: func(context.Context, netguard.Handle) (netguard.Resolution, error) {
			return netguard.Resolution{}, netguard.ErrQueryBudget
		}}
		if _, err := NewResolution(qBudget).Run(context.Background(), netguard.Handle{}, target); !errors.Is(err, netguard.ErrQueryBudget) {
			t.Fatalf("budget: got %v, want ErrQueryBudget", err)
		}
	})
}

func TestZoneStates(t *testing.T) {
	const target = "example.com"
	goodSOA := "ns1.example.com. hostmaster.example.com. 2026121801 3600 600 1209600 300"

	t.Run("not applicable when no NS or SOA", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " NS":  {Outcome: "nodata"},
			target + " SOA": {Outcome: "nodata"},
		}}
		res, err := NewZone(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.NotApplicable || res.Reason != "no_zone_data_at_name" || len(res.Observations) != 0 {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("alias outcome yields UNKNOWN rather than invalid NotApplicable basis", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " NS":  {Outcome: "alias", Aliases: []string{"cdn.example.net"}},
			target + " SOA": {Outcome: "alias", Aliases: []string{"cdn.example.net"}},
		}}
		res, err := NewZone(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Unknown || res.Reason != "cname_at_name" || len(res.Observations) != 2 {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("pass with two nameservers and valid SOA", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " NS": {Outcome: "answer", Records: []netguard.Record{
				{Type: "NS", Value: "ns1.example.com."},
				{Type: "NS", Value: "ns2.example.com."},
			}},
			target + " SOA": {Outcome: "answer", Records: []netguard.Record{{Type: "SOA", Value: goodSOA}}},
		}}
		q.allowed = NewZone(q).Operations(target)
		res, err := NewZone(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass || len(res.Findings) != 0 {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("single nameserver and bad SOA timers", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " NS": {Outcome: "answer", Records: []netguard.Record{
				{Type: "NS", Value: "ns1.example.com."},
				{Type: "NS", Value: "NS1.EXAMPLE.COM."}, // duplicate case-insensitive
			}},
			target + " SOA": {Outcome: "answer", Records: []netguard.Record{
				{Type: "SOA", Value: "ns1.example.com. hm.example.com. 1 300 600 400 100000"},
			}},
		}}
		res, err := NewZone(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || len(res.Findings) != 2 {
			t.Fatalf("%+v %v", res, err)
		}
		keys := []string{res.Findings[0].Key, res.Findings[1].Key}
		if !slices.Contains(keys, "single-nameserver") || !slices.Contains(keys, "soa-timers") {
			t.Fatalf("unexpected keys %v", keys)
		}
	})

	t.Run("malformed SOA and conflicting outcomes", func(t *testing.T) {
		qBad := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " NS":  {Outcome: "nodata"},
			target + " SOA": {Outcome: "answer", Records: []netguard.Record{{Type: "SOA", Value: "bad soa"}}},
		}}
		if _, err := NewZone(qBad).Run(context.Background(), netguard.Handle{}, target); !errors.Is(err, netguard.ErrDNS) {
			t.Fatalf("malformed SOA: %v", err)
		}

		qConflict := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " NS":  {Outcome: "nxdomain"},
			target + " SOA": {Outcome: "answer", Records: []netguard.Record{{Type: "SOA", Value: goodSOA}}},
		}}
		if _, err := NewZone(qConflict).Run(context.Background(), netguard.Handle{}, target); !errors.Is(err, netguard.ErrDNS) {
			t.Fatalf("conflict: %v", err)
		}
	})
}

func TestCAAStatesAndDiscovery(t *testing.T) {
	const target = "sub.app.example.com"

	t.Run("operations capped at 8 labels", func(t *testing.T) {
		deep := "l1.l2.l3.l4.l5.l6.l7.l8.l9.example.com"
		ops := NewCAA(&fakeQuerier{}).Operations(deep)
		if len(ops) != maxCAAWalk {
			t.Fatalf("got %d ops, want %d", len(ops), maxCAAWalk)
		}
	})

	t.Run("discovers issue on parent and stops climbing", func(t *testing.T) {
		q := &fakeQuerier{
			answers: map[string]netguard.Answer{
				"app.example.com CAA": {Outcome: "nodata"},
				"example.com CAA": {Outcome: "answer", Records: []netguard.Record{
					{Type: "CAA", Value: `0 issue "letsencrypt.org"`},
				}},
			},
		}
		q.allowed = NewCAA(q).Operations(target)
		res, err := NewCAA(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass || len(res.Observations) != 3 {
			t.Fatalf("%+v %v asked=%v", res, err, q.asked)
		}
		if slices.Contains(q.asked, "dns:com:CAA") {
			t.Errorf("climbed past parent with CAA: %v", q.asked)
		}
	})

	t.Run("deny-all semicolon issue is effective", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " CAA": {Outcome: "answer", Records: []netguard.Record{{Type: "CAA", Value: `0 issue ";"`}}},
		}}
		res, err := NewCAA(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("iodef-only and issuewild-only impose no ordinary restriction", func(t *testing.T) {
		for name, val := range map[string]string{
			"iodef only":     `0 iodef "mailto:sec@example.com?token=SECRET123"`,
			"issuewild only": `0 issuewild "letsencrypt.org"`,
		} {
			q := &fakeQuerier{answers: map[string]netguard.Answer{
				target + " CAA": {Outcome: "answer", Records: []netguard.Record{{Type: "CAA", Value: val}}},
			}}
			res, err := NewCAA(q).Run(context.Background(), netguard.Handle{}, target)
			if err != nil || res.State != findings.Warning || len(res.Findings) != 1 ||
				res.Findings[0].Key != "no-effective-caa" {
				t.Fatalf("%s: %+v %v", name, res, err)
			}
			for _, ev := range res.Findings[0].Evidence {
				if strings.Contains(ev.Data["value"], "SECRET123") {
					t.Errorf("%s: secret leaked into evidence: %+v", name, ev)
				}
			}
		}
	})

	t.Run("unknown critical tag flagged and non-critical unknown ignored", func(t *testing.T) {
		qCrit := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " CAA": {Outcome: "answer", Records: []netguard.Record{
				{Type: "CAA", Value: `128 futuretag "x"`},
				{Type: "CAA", Value: `0 issue "letsencrypt.org"`},
			}},
		}}
		res, err := NewCAA(qCrit).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || len(res.Findings) != 1 ||
			res.Findings[0].Key != "caa-unknown-critical" {
			t.Fatalf("critical: %+v %v", res, err)
		}

		qNonCrit := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " CAA": {Outcome: "answer", Records: []netguard.Record{
				{Type: "CAA", Value: `0 futuretag "x"`},
				{Type: "CAA", Value: `0 issue "letsencrypt.org"`},
			}},
		}}
		res, err = NewCAA(qNonCrit).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass {
			t.Fatalf("non-critical: %+v %v", res, err)
		}
	})

	t.Run("no CAA anywhere and malformed CAA", func(t *testing.T) {
		qEmpty := &fakeQuerier{}
		res, err := NewCAA(qEmpty).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || res.Findings[0].Key != "no-effective-caa" {
			t.Fatalf("empty: %+v %v", res, err)
		}

		qBad := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " CAA": {Outcome: "answer", Records: []netguard.Record{{Type: "CAA", Value: "bad"}}},
		}}
		if _, err := NewCAA(qBad).Run(context.Background(), netguard.Handle{}, target); !errors.Is(err, netguard.ErrDNS) {
			t.Fatalf("malformed: %v", err)
		}
	})
}

func TestDNSSECStates(t *testing.T) {
	const target = "example.com"
	keyRec := netguard.Record{Type: "DNSKEY", Value: "257 3 13 abc"}
	dsRec := netguard.Record{Type: "DS", Value: "12345 13 2 deadbeef"}

	t.Run("absent", func(t *testing.T) {
		q := &fakeQuerier{}
		res, err := NewDNSSEC(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || res.Findings[0].Key != "dnssec-records-absent" {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("dnskey without ds", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " DNSKEY": {Outcome: "answer", Records: []netguard.Record{keyRec}},
		}}
		res, err := NewDNSSEC(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || res.Findings[0].Key != "dnskey-without-observed-ds" {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("ds without dnskey", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " DS": {Outcome: "answer", Records: []netguard.Record{dsRec}},
		}}
		res, err := NewDNSSEC(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || res.Findings[0].Key != "ds-without-observed-dnskey" {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("both present stays unknown even with AD bit", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " DNSKEY": {Outcome: "answer", AD: true, Records: []netguard.Record{keyRec}},
			target + " DS":     {Outcome: "answer", AD: true, Records: []netguard.Record{dsRec}},
		}}
		res, err := NewDNSSEC(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Unknown || res.Reason != "records_present_not_validated" || len(res.Findings) != 0 {
			t.Fatalf("%+v %v", res, err)
		}
	})
}

func TestRegistryAndCancelledContext(t *testing.T) {
	q := &fakeQuerier{}
	reg, err := engine.NewRegistry(
		engine.Registration{ID: "dns.resolution", Check: NewResolution(q)},
		engine.Registration{ID: "dns.zone", Check: NewZone(q)},
		engine.Registration{ID: "dns.caa", Check: NewCAA(q)},
		engine.Registration{ID: "dns.dnssec", Check: NewDNSSEC(q)},
	)
	if err != nil {
		t.Fatalf("NewRegistry rejected M2-A checks: %v", err)
	}
	if len(reg.Checks()) != 4 {
		t.Fatalf("got %d checks, want 4", len(reg.Checks()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for id, chk := range reg.Checks() {
		if _, err := chk.Run(ctx, netguard.Handle{}, "example.com"); !errors.Is(err, context.Canceled) {
			t.Errorf("%s ignored cancelled context: %v", id, err)
		}
	}

	// Ensure planner catalogue IDs and mandatory flag match what we registered.
	var dnsPlanned []planner.Check
	for _, c := range planner.Catalogue() {
		if c.Module == "dns" {
			dnsPlanned = append(dnsPlanned, c)
		}
	}
	if len(dnsPlanned) != 4 || !dnsPlanned[0].Mandatory || dnsPlanned[0].ID != "dns.resolution" {
		t.Fatalf("unexpected catalogue: %+v", dnsPlanned)
	}
	_ = time.Second
}
