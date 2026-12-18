package email

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

type fakeQuerier struct {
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

func TestMXStates(t *testing.T) {
	const target = "example.com"

	t.Run("pass valid and null MX", func(t *testing.T) {
		for name, recs := range map[string][]netguard.Record{
			"normal": {{Type: "MX", Value: "10 mx1.example.com."}, {Type: "MX", Value: "20 mx2.example.com."}},
			"null":   {{Type: "MX", Value: "0 ."}},
		} {
			q := &fakeQuerier{answers: map[string]netguard.Answer{target + " MX": {Outcome: "answer", Records: recs}}}
			res, err := NewMX(q).Run(context.Background(), netguard.Handle{}, target)
			if err != nil || res.State != findings.Pass {
				t.Errorf("%s: %+v %v", name, res, err)
			}
		}
	})

	t.Run("missing MX is unknown implicit MX", func(t *testing.T) {
		q := &fakeQuerier{answers: map[string]netguard.Answer{target + " MX": {Outcome: "nodata"}}}
		res, err := NewMX(q).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Unknown || res.Reason != "no_mx_record_implicit_mx_applies" {
			t.Fatalf("%+v %v", res, err)
		}
	})

	t.Run("ip target warning and null+ordinary malformed", func(t *testing.T) {
		qIP := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " MX": {Outcome: "answer", Records: []netguard.Record{{Type: "MX", Value: "10 192.0.2.10"}}},
		}}
		res, err := NewMX(qIP).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || res.Findings[0].Key != "mx-target-is-ip" {
			t.Fatalf("ip mx: %+v %v", res, err)
		}

		qCombined := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " MX": {Outcome: "answer", Records: []netguard.Record{
				{Type: "MX", Value: "0 ."},
				{Type: "MX", Value: "10 mx.example.com."},
			}},
		}}
		if _, err := NewMX(qCombined).Run(context.Background(), netguard.Handle{}, target); !errors.Is(err, netguard.ErrDNS) {
			t.Fatalf("combined null MX: %v", err)
		}
	})
}

func TestSPFStates(t *testing.T) {
	const target = "example.com"
	run := func(txts ...string) (engine.Result, error) {
		var recs []netguard.Record
		for _, v := range txts {
			recs = append(recs, netguard.Record{Type: "TXT", Value: v})
		}
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			target + " TXT": {Outcome: "answer", Records: recs},
		}}
		if len(recs) == 0 {
			q.answers[target+" TXT"] = netguard.Answer{Outcome: "nodata"}
		}
		return NewSPF(q).Run(context.Background(), netguard.Handle{}, target)
	}

	t.Run("missing and multiple and pass", func(t *testing.T) {
		res, err := run()
		if err != nil || res.State != findings.Warning || res.Findings[0].Key != "spf-missing" {
			t.Fatalf("missing: %+v %v", res, err)
		}
		res, err = run("v=spf1 -all", "v=spf1 ~all")
		if err != nil || res.State != findings.Fail || res.Findings[0].Key != "spf-multiple" {
			t.Fatalf("multiple: %+v %v", res, err)
		}
		res, err = run("unrelated token=SECRET_VALUE", "v=spf1 ip4:192.0.2.0/24 -all")
		if err != nil || res.State != findings.Pass {
			t.Fatalf("pass: %+v %v", res, err)
		}
	})

	t.Run("all qualifiers and ptr", func(t *testing.T) {
		for policy, want := range map[string]struct {
			state findings.State
			key   string
		}{
			"v=spf1 +all":     {findings.Fail, "spf-allow-all"},
			"v=spf1 all":      {findings.Fail, "spf-allow-all"},
			"v=spf1 ?all":     {findings.Warning, "spf-neutral-all"},
			"v=spf1 ~all":     {findings.Warning, "spf-softfail-all"},
			"v=spf1 ptr -all": {findings.Warning, "spf-ptr"},
		} {
			res, err := run(policy)
			if err != nil || res.State != want.state || res.Findings[0].Key != want.key {
				t.Errorf("%q: got %+v %v, want %s/%s", policy, res, err, want.state, want.key)
			}
		}
	})

	t.Run("lookup boundary 9 10 11", func(t *testing.T) {
		mk := func(n int) string {
			parts := []string{"v=spf1"}
			for range n {
				parts = append(parts, "include:a.example")
			}
			parts = append(parts, "-all")
			return strings.Join(parts, " ")
		}
		for _, n := range []int{9, 10} {
			res, err := run(mk(n))
			if err != nil || res.State != findings.Pass {
				t.Errorf("%d lookups: %+v %v", n, res, err)
			}
		}
		res, err := run(mk(11))
		if err != nil || res.State != findings.Warning || res.Findings[0].Key != "spf-lookup-limit" {
			t.Errorf("11 lookups: %+v %v", res, err)
		}
	})

	t.Run("control char and redirect without all and ip4/ip6 validation", func(t *testing.T) {
		res, err := run("v=spf1\x00 -all")
		if err != nil || res.State != findings.Unknown {
			t.Fatalf("control char: %+v %v", res, err)
		}
		res, err = run("v=spf1 redirect=_spf.example.net")
		if err != nil || res.State != findings.Unknown || res.Reason != "nested_policy_not_evaluated" {
			t.Fatalf("redirect: %+v %v", res, err)
		}
		for _, bad := range []string{"v=spf1 ip4:not-an-ip -all", "v=spf1 ip4:2001:db8::/32 -all", "v=spf1 ip6:192.0.2.1 -all"} {
			if res, err := run(bad); err != nil || res.State != findings.Unknown || res.Reason != "unparseable_spf" {
				t.Fatalf("invalid IP %q: %+v %v", bad, res, err)
			}
		}
		if res, err := run("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"); err != nil || res.State != findings.Pass {
			t.Fatalf("valid ip4/ip6 pass: %+v %v", res, err)
		}
	})
}

func TestDMARCStates(t *testing.T) {
	const target = "example.com"
	run := func(txts ...string) (engine.Result, error) {
		var recs []netguard.Record
		for _, v := range txts {
			recs = append(recs, netguard.Record{Type: "TXT", Value: v})
		}
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			"_dmarc." + target + " TXT": {Outcome: "answer", Records: recs},
		}}
		if len(recs) == 0 {
			q.answers["_dmarc."+target+" TXT"] = netguard.Answer{Outcome: "nodata"}
		}
		return NewDMARC(q).Run(context.Background(), netguard.Handle{}, target)
	}

	if res, err := run(); err != nil || res.State != findings.Unknown || res.Reason != "inherited_policy_not_examined" {
		t.Fatalf("missing: %+v %v", res, err)
	}
	if res, err := run("v=DMARC1; p=reject", "v=DMARC1; p=none"); err != nil || res.State != findings.Fail || res.Findings[0].Key != "dmarc-multiple" {
		t.Fatalf("multiple: %+v %v", res, err)
	}
	if res, err := run("v=DMARC1; p=bogus"); err != nil || res.State != findings.Fail || res.Findings[0].Key != "dmarc-invalid" {
		t.Fatalf("invalid: %+v %v", res, err)
	}
	if res, err := run("v=DMARC1; p=none"); err != nil || res.State != findings.Warning || res.Findings[0].Key != "dmarc-monitoring-only" {
		t.Fatalf("p=none: %+v %v", res, err)
	}
	if res, err := run("v=DMARC1; p=reject; t=y"); err != nil || res.State != findings.Warning || res.Findings[0].Key != "dmarc-test-mode" {
		t.Fatalf("test mode: %+v %v", res, err)
	}
	// Legacy pct=0 is ignored per RFC 9989; p=quarantine passes.
	if res, err := run("v=DMARC1; p=quarantine; pct=0; rua=mailto:dmarc@example.com"); err != nil || res.State != findings.Pass {
		t.Fatalf("pass: %+v %v", res, err)
	}
}

func TestDKIMStates(t *testing.T) {
	const target = "example.com"
	rsaKey := func(bits int) string {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		n.SetBit(n, 0, 1)
		der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edB64 := base64.StdEncoding.EncodeToString(edPub)

	t.Run("no selectors declared is N/A and sends nothing", func(t *testing.T) {
		q := &fakeQuerier{}
		res, err := NewDKIM(q, nil).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.NotApplicable || res.Reason != "no_dkim_selectors_declared" || len(q.asked) != 0 {
			t.Fatalf("%+v %v asked=%v", res, err, q.asked)
		}
	})

	t.Run("valid rsa 2048 and ed25519 pass and undeclared never queried", func(t *testing.T) {
		sels := map[string][]string{target: {"s1", "s2"}}
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			"s1._domainkey." + target + " TXT":     {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; k=rsa; p=" + rsaKey(2048)}}},
			"s2._domainkey." + target + " TXT":     {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; k=ed25519; p=" + edB64}}},
			"secret._domainkey." + target + " TXT": {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; k=rsa; p=bad"}}},
		}}
		chk := NewDKIM(q, sels)
		q.allowed = chk.Operations(target)
		res, err := chk.Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass || slices.Contains(q.asked, "dns:secret._domainkey."+target+":TXT") {
			t.Fatalf("%+v %v asked=%v", res, err, q.asked)
		}
	})

	t.Run("missing revoked weak short and invalid keys", func(t *testing.T) {
		sels := map[string][]string{target: {"miss", "rev", "weak", "short", "badb64", "wrongalg"}}
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			"rev._domainkey." + target + " TXT":      {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; p="}}},
			"weak._domainkey." + target + " TXT":     {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; k=rsa; p=" + rsaKey(768)}}},
			"short._domainkey." + target + " TXT":    {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; k=rsa; p=" + rsaKey(1024)}}},
			"badb64._domainkey." + target + " TXT":   {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; k=rsa; p=!!!"}}},
			"wrongalg._domainkey." + target + " TXT": {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: "v=DKIM1; k=rsa; p=" + edB64}}},
		}}
		res, err := NewDKIM(q, sels).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Fail || len(res.Findings) != 6 {
			t.Fatalf("%+v %v", res, err)
		}
		var keys []string
		for _, f := range res.Findings {
			keys = append(keys, f.Key)
		}
		for _, want := range []string{
			"dkim-missing:miss", "dkim-selector-revoked:rev", "dkim-weak-key:weak",
			"dkim-short-key:short", "dkim-invalid-key:badb64", "dkim-invalid-key:wrongalg",
		} {
			if !slices.Contains(keys, want) {
				t.Errorf("missing finding %q in %v", want, keys)
			}
		}
	})

	t.Run("registry accepts all four email checks", func(t *testing.T) {
		q := &fakeQuerier{}
		reg, err := engine.NewRegistry(
			engine.Registration{ID: "email.mx", Check: NewMX(q)},
			engine.Registration{ID: "email.spf", Check: NewSPF(q)},
			engine.Registration{ID: "email.dmarc", Check: NewDMARC(q)},
			engine.Registration{ID: "email.dkim", Check: NewDKIM(q, nil)},
		)
		if err != nil || len(reg.Checks()) != 4 {
			t.Fatalf("%v", err)
		}
	})
}
