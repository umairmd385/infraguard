package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

type stubNetClient struct {
	addrs []netip.Addr
	certs []netguard.TLSInfo
	idx   int
}

func (s *stubNetClient) Query(_ context.Context, _ netguard.Handle, name, typ string) (netguard.Answer, error) {
	switch typ {
	case "NS":
		return netguard.Answer{Outcome: "answer", Records: []netguard.Record{{Type: "NS", Value: "ns1.example.com."}}}, nil
	case "SOA":
		return netguard.Answer{Outcome: "answer", Records: []netguard.Record{{Type: "SOA", Value: "ns1.example.com. host.example.com. 1 3600 600 1209600 300"}}}, nil
	case "CAA":
		return netguard.Answer{Outcome: "answer", Records: []netguard.Record{{Type: "CAA", Value: `0 issue "letsencrypt.org"`}}}, nil
	case "DNSKEY", "DS", "MX", "TXT":
		return netguard.Answer{Outcome: "nodata"}, nil
	}
	return netguard.Answer{Outcome: "nodata"}, nil
}

func (s *stubNetClient) Resolve(context.Context, netguard.Handle) (netguard.Resolution, error) {
	return netguard.Resolution{
		Name:      "example.com",
		A:         netguard.Family{Outcome: "answer", Count: len(s.addrs)},
		AAAA:      netguard.Family{Outcome: "nodata"},
		Addresses: s.addrs,
	}, nil
}

func (s *stubNetClient) Handshake(_ context.Context, _ netguard.Handle, _ netip.Addr) (netguard.TLSInfo, error) {
	i := s.idx % len(s.certs)
	s.idx++
	return s.certs[i], nil
}

func (s *stubNetClient) HandshakeAt(_ context.Context, _ netguard.Handle, _ netip.Addr, ver uint16) (netguard.Probe, error) {
	if ver == 0x0301 {
		return netguard.Probe{Version: ver, Negotiation: netguard.Accepted, Verification: netguard.Untrusted}, nil
	}
	return netguard.Probe{Version: ver, Negotiation: netguard.RejectedByServer}, nil
}

func (s *stubNetClient) Get(context.Context, netguard.Handle, netip.Addr) (netguard.Response, error) {
	return netguard.Response{
		Status: 200,
		Proto:  "HTTP/1.1",
		Header: map[string][]string{
			"Server":       {"nginx/1.24.0"},
			"X-Powered-By": {"PHP/8.2.12"},
			"X-Debug":      {"secret"},
			"X-Runtime":    {"0.01"},
			"Set-Cookie": {
				"session_id=SECRET_A; Path=/",
				"__Host-auth=SECRET_B; Path=/",
			},
		},
	}, nil
}

func TestRegisterChecksCoversCatalogue(t *testing.T) {
	reg, err := registerChecks(&netguard.Guard{}, map[string][]string{"example.com": {"s1"}})
	if err != nil {
		t.Fatalf("registerChecks failed: %v", err)
	}
	checks := reg.Checks()
	cat := planner.Catalogue()
	if len(checks) != len(cat) {
		t.Fatalf("registered %d checks, catalogue has %d", len(checks), len(cat))
	}
	for _, c := range cat {
		if _, ok := checks[c.ID]; !ok {
			t.Errorf("missing registered check %q", c.ID)
		}
	}
}

func TestExpectWithGuardStaticAndSamplingScopes(t *testing.T) {
	fn := expectWithGuard(nil, map[string][]string{"example.com": {"S1", "s1", "  s2 "}})

	for _, tc := range []struct {
		id, target, wantNA string
		wantExp            []string
	}{
		{"dns.resolution", "example.com", "", []string{"dns:example.com:A", "dns:example.com:AAAA"}},
		{"dns.zone", "example.com", "", []string{"dns:example.com:NS", "dns:example.com:SOA"}},
		{"dns.dnssec", "example.com", "", []string{"dns:example.com:DS", "dns:example.com:DNSKEY"}},
		{"email.mx", "example.com", "", []string{"dns:example.com:MX"}},
		{"email.spf", "example.com", "", []string{"dns:example.com:TXT"}},
		{"email.dmarc", "example.com", "", []string{"dns:_dmarc.example.com:TXT"}},
		{"email.dkim", "example.com", "", []string{"dns:s1._domainkey.example.com:TXT", "dns:s2._domainkey.example.com:TXT"}},
		{"email.dkim", "other.example", "no_dkim_selectors_declared", nil},
	} {
		s := fn(planner.Check{ID: tc.id, Target: tc.target}, netguard.Handle{})
		if s == nil || s.NotApplicable != tc.wantNA || !slices.Equal(s.Expected, tc.wantExp) {
			t.Errorf("%s (%s): got %+v", tc.id, tc.target, s)
		}
	}

	// Oversized selector counts stay bounded by findings.MaxObservations.
	many := make([]string, findings.MaxObservations+5)
	for i := range many {
		many[i] = "s" + string(rune('a'+i))
	}
	fnMany := expectWithGuard(nil, map[string][]string{"example.com": many})
	sMany := fnMany(planner.Check{ID: "email.dkim", Target: "example.com"}, netguard.Handle{})
	if len(sMany.Expected) != findings.MaxObservations {
		t.Fatalf("expected %d max observations, got %d", findings.MaxObservations, len(sMany.Expected))
	}
}

func TestWiredChecksValidateThroughCollectorAndScope(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mkCert := func(end time.Time) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(end.UnixNano()),
			Subject:      pkix.Name{CommonName: "example.com"},
			NotBefore:    time.Now().Add(-72 * time.Hour),
			NotAfter:     end,
			DNSNames:     []string{"example.com"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	client := &stubNetClient{
		addrs: []netip.Addr{ip1, ip2},
		certs: []netguard.TLSInfo{
			{Chain: []*x509.Certificate{mkCert(time.Now().Add(-2 * time.Hour))}},
			{Chain: []*x509.Certificate{mkCert(time.Now().Add(-1 * time.Hour))}},
		},
	}
	sels := map[string][]string{"example.com": {"S1", "s1"}}
	reg, err := registerChecksWith(client, sels)
	if err != nil {
		t.Fatal(err)
	}
	expectFn := expectWithGuard(nil, sels)

	var col findings.Collector
	for _, pc := range planner.Catalogue() {
		pc.Target = "example.com"
		chk := reg.Checks()[pc.ID]
		res, err := chk.Run(context.Background(), netguard.Handle{}, pc.Target)
		if err != nil {
			t.Fatalf("check %s failed: %v", pc.ID, err)
		}
		for _, f := range res.Findings {
			if f.CheckID != pc.ID || f.Asset.Name != pc.Target {
				t.Errorf("%s emitted mismatched finding %+v", pc.ID, f)
			}
			if err := col.Add(f); err != nil {
				t.Errorf("collector rejected finding from %s (%s): %v", pc.ID, f.Key, err)
			}
		}
		scope := expectFn(pc, netguard.Handle{})
		if scope != nil && len(scope.Expected) > 0 {
			for _, o := range res.Observations {
				if !slices.Contains(scope.Expected, o.ID) {
					t.Errorf("%s emitted observation %q outside scope %v", pc.ID, o.ID, scope.Expected)
				}
			}
		}
	}
	if len(col.Findings()) == 0 {
		t.Fatal("expected findings from multi-banner/cookie/cert fixture")
	}
}
