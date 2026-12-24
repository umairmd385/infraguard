package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

type fakeDialer struct {
	res         netguard.Resolution
	resErr      error
	handshakes  map[netip.Addr]netguard.TLSInfo
	handshakeFn func(addr netip.Addr) (netguard.TLSInfo, error)
	probes      map[uint16]netguard.Probe
	probeErrs   map[uint16]error
	seenAddrs   []netip.Addr
}

func (f *fakeDialer) Resolve(context.Context, netguard.Handle) (netguard.Resolution, error) {
	return f.res, f.resErr
}

func (f *fakeDialer) Handshake(_ context.Context, _ netguard.Handle, addr netip.Addr) (netguard.TLSInfo, error) {
	f.seenAddrs = append(f.seenAddrs, addr)
	if f.handshakeFn != nil {
		return f.handshakeFn(addr)
	}
	info, ok := f.handshakes[addr]
	if !ok {
		return netguard.TLSInfo{}, netguard.ErrConnect
	}
	return info, nil
}

func (f *fakeDialer) HandshakeAt(_ context.Context, _ netguard.Handle, addr netip.Addr, ver uint16) (netguard.Probe, error) {
	f.seenAddrs = append(f.seenAddrs, addr)
	if err := f.probeErrs[ver]; err != nil {
		return netguard.Probe{Version: ver, Negotiation: netguard.Inconclusive, Verification: netguard.NotEvaluated}, err
	}
	p, ok := f.probes[ver]
	if !ok {
		return netguard.Probe{Version: ver, Negotiation: netguard.Inconclusive, Verification: netguard.NotEvaluated}, nil
	}
	return p, nil
}

func genECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func genCert(t *testing.T, cn string, sans []string, notBefore, notAfter time.Time, signerKey any, signerCert *x509.Certificate, sigAlg x509.SignatureAlgorithm, pub any, priv any, isCA bool) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              sans,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SignatureAlgorithm:    sigAlg,
	}
	if signerCert == nil {
		signerCert = tmpl
	}
	if signerKey == nil {
		signerKey = priv
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, pub, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func findingKeys(res engine.Result) []string {
	out := make([]string, len(res.Findings))
	for i, f := range res.Findings {
		out[i] = f.Key
	}
	return out
}

func TestCertificateStates(t *testing.T) {
	const target = "example.com"
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rootKey := genECDSAKey(t, elliptic.P256())
	root := genCert(t, "Test Root", nil, now.Add(-48*time.Hour), now.Add(3650*24*time.Hour), nil, nil, 0, &rootKey.PublicKey, rootKey, true)
	leafKey := genECDSAKey(t, elliptic.P256())

	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	validLeaf := genCert(t, target, []string{target}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)

	t.Run("valid leaf and up to four addresses sampled", func(t *testing.T) {
		addrs := make([]netip.Addr, 6)
		handshakes := map[netip.Addr]netguard.TLSInfo{}
		for i := range addrs {
			a := netip.MustParseAddr("192.0.2." + string(rune('1'+i)))
			addrs[i] = a
			handshakes[a] = netguard.TLSInfo{Chain: []*x509.Certificate{validLeaf, root}, Verified: true}
		}
		d := &fakeDialer{
			res:        netguard.Resolution{Addresses: addrs},
			handshakes: handshakes,
		}
		chk := Certificate{d: d, now: func() time.Time { return now }}
		res, err := chk.Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass || len(d.seenAddrs) != 4 || len(res.Observations) != 4 {
			t.Fatalf("got state=%v err=%v addrs=%d obs=%d", res.State, err, len(d.seenAddrs), len(res.Observations))
		}
	})

	t.Run("long NotBefore lifetime is never guessed", func(t *testing.T) {
		longLeaf := genCert(t, target, []string{target}, now.Add(-24*time.Hour), now.Add(500*24*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		d := &fakeDialer{
			res:        netguard.Resolution{Addresses: []netip.Addr{ip1}},
			handshakes: map[netip.Addr]netguard.TLSInfo{ip1: {Chain: []*x509.Certificate{longLeaf, root}, Verified: true}},
		}
		chk := Certificate{d: d, now: func() time.Time { return now }}
		res, err := chk.Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Pass || len(res.Findings) != 0 {
			t.Fatalf("expected PASS with no guessed lifetime finding, got %+v err=%v", res, err)
		}
	})

	t.Run("expiry and name mismatch are reported independently", func(t *testing.T) {
		expiredWrong := genCert(t, "other.example", []string{"other.example"}, now.Add(-72*time.Hour), now.Add(-2*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		d := &fakeDialer{
			res:        netguard.Resolution{Addresses: []netip.Addr{ip1}},
			handshakes: map[netip.Addr]netguard.TLSInfo{ip1: {Chain: []*x509.Certificate{expiredWrong}, Verified: false, Problem: "expired", ChainTrusted: true}},
		}
		chk := Certificate{d: d, now: func() time.Time { return now }}
		res, err := chk.Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Fail {
			t.Fatalf("expected FAIL, got %+v %v", res, err)
		}
		keys := findingKeys(res)
		if !slices.Equal(keys, []string{"cert-expired", "cert-name-mismatch"}) {
			t.Fatalf("expected expiry and mismatch, got %v", keys)
		}

		info := d.handshakes[ip1]
		info.ChainTrusted = false
		d.handshakes[ip1] = info
		res, err = chk.Run(context.Background(), netguard.Handle{}, target)
		if err != nil || !slices.Equal(findingKeys(res), []string{"cert-expired", "cert-name-mismatch", "cert-verification-failed"}) {
			t.Fatalf("expected the untrusted chain too, got %v %v", findingKeys(res), err)
		}
	})

	t.Run("not yet valid, name mismatch, untrusted, expiring soon, diff address", func(t *testing.T) {
		future := genCert(t, target, []string{target}, now.Add(48*time.Hour), now.Add(90*24*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		mismatch := genCert(t, "other.example", []string{"other.example"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		expSoon := genCert(t, target, []string{target}, now.Add(-24*time.Hour), now.Add(10*24*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)

		for _, tc := range []struct {
			name string
			info netguard.TLSInfo
			want findings.State
			key  string
		}{
			{"future", netguard.TLSInfo{Chain: []*x509.Certificate{future}, Verified: false}, findings.Fail, "cert-not-yet-valid"},
			{"mismatch", netguard.TLSInfo{Chain: []*x509.Certificate{mismatch}, Verified: false}, findings.Fail, "cert-name-mismatch"},
			{"untrusted", netguard.TLSInfo{Chain: []*x509.Certificate{validLeaf}, Verified: false, Problem: "unknown authority"}, findings.Fail, "cert-verification-failed"},
			{"expiring", netguard.TLSInfo{Chain: []*x509.Certificate{expSoon}, Verified: true}, findings.Warning, "cert-expiring-soon"},
		} {
			d := &fakeDialer{
				res:        netguard.Resolution{Addresses: []netip.Addr{ip1}},
				handshakes: map[netip.Addr]netguard.TLSInfo{ip1: tc.info},
			}
			res, err := (Certificate{d: d, now: func() time.Time { return now }}).Run(context.Background(), netguard.Handle{}, target)
			if err != nil || res.State != tc.want || !slices.Contains(findingKeys(res), tc.key) {
				t.Fatalf("%s: got state=%v keys=%v err=%v", tc.name, res.State, findingKeys(res), err)
			}
		}

		// Two differing valid leaf certificates across endpoints -> cert-differs-by-address.
		otherLeaf := genCert(t, target, []string{target}, now.Add(-24*time.Hour), now.Add(80*24*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		d := &fakeDialer{
			res: netguard.Resolution{Addresses: []netip.Addr{ip1, ip2}},
			handshakes: map[netip.Addr]netguard.TLSInfo{
				ip1: {Chain: []*x509.Certificate{validLeaf}, Verified: true},
				ip2: {Chain: []*x509.Certificate{otherLeaf}, Verified: true},
			},
		}
		res, err := (Certificate{d: d, now: func() time.Time { return now }}).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Warning || !slices.Contains(findingKeys(res), "cert-differs-by-address") {
			t.Fatalf("differs: %+v %v", res, err)
		}

		// Two distinct expired certificates across two endpoints emit unique collector fingerprints.
		expA := genCert(t, target, []string{target}, now.Add(-72*time.Hour), now.Add(-2*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		expB := genCert(t, target, []string{target}, now.Add(-72*time.Hour), now.Add(-1*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		dDup := &fakeDialer{
			res: netguard.Resolution{Addresses: []netip.Addr{ip1, ip2}},
			handshakes: map[netip.Addr]netguard.TLSInfo{
				ip1: {Chain: []*x509.Certificate{expA}, Verified: false},
				ip2: {Chain: []*x509.Certificate{expB}, Verified: false},
			},
		}
		res, err = (Certificate{d: dDup, now: func() time.Time { return now }}).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Fail {
			t.Fatalf("two expired certs: %+v %v", res, err)
		}
		var col findings.Collector
		for _, f := range res.Findings {
			if err := col.Add(f); err != nil {
				t.Fatalf("collector rejected finding %q: %v", f.Key, err)
			}
		}
	})

	t.Run("weak rsa 1024, weak ecc p224, sha1 leaf vs legacy sha1 root", func(t *testing.T) {
		rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		weakRSACert := genCert(t, target, []string{target}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), rootKey, root, 0, &rsa1024.PublicKey, rsa1024, false)

		p224Key := genECDSAKey(t, elliptic.P224())
		weakECCCert := genCert(t, target, []string{target}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), rootKey, root, 0, &p224Key.PublicKey, p224Key, false)

		sha1Key := genECDSAKey(t, elliptic.P256())
		sha1Leaf := genCert(t, target, []string{target}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), rootKey, root, x509.ECDSAWithSHA1, &sha1Key.PublicKey, sha1Key, false)
		sha1Root := genCert(t, "Legacy SHA1 Root", nil, now.Add(-48*time.Hour), now.Add(3650*24*time.Hour), rootKey, nil, x509.ECDSAWithSHA1, &rootKey.PublicKey, rootKey, true)

		for _, tc := range []struct {
			name string
			info netguard.TLSInfo
			want findings.State
			key  string
		}{
			{"rsa1024", netguard.TLSInfo{Chain: []*x509.Certificate{weakRSACert, root}, Verified: true}, findings.Fail, "cert-weak-key"},
			{"p224", netguard.TLSInfo{Chain: []*x509.Certificate{weakECCCert, root}, Verified: true}, findings.Fail, "cert-weak-key"},
			{"sha1 leaf", netguard.TLSInfo{Chain: []*x509.Certificate{sha1Leaf, root}, Verified: true}, findings.Fail, "cert-weak-signature"},
			{"sha1 root ignored", netguard.TLSInfo{Chain: []*x509.Certificate{validLeaf, sha1Root}, Verified: true}, findings.Pass, ""},
		} {
			d := &fakeDialer{
				res:        netguard.Resolution{Addresses: []netip.Addr{ip1}},
				handshakes: map[netip.Addr]netguard.TLSInfo{ip1: tc.info},
			}
			res, err := (Certificate{d: d, now: func() time.Time { return now }}).Run(context.Background(), netguard.Handle{}, target)
			if err != nil || res.State != tc.want || (tc.key != "" && !slices.Contains(findingKeys(res), tc.key)) {
				t.Fatalf("%s: got state=%v keys=%v err=%v", tc.name, res.State, findingKeys(res), err)
			}
		}
	})

	t.Run("partial address failures and blocked addresses", func(t *testing.T) {
		expired := genCert(t, target, []string{target}, now.Add(-48*time.Hour), now.Add(-1*time.Hour), rootKey, root, 0, &leafKey.PublicKey, leafKey, false)
		// ip1 valid, ip2 timeout -> UNKNOWN incomplete_observations.
		d1 := &fakeDialer{
			res: netguard.Resolution{Addresses: []netip.Addr{ip1, ip2}},
			handshakeFn: func(addr netip.Addr) (netguard.TLSInfo, error) {
				if addr == ip1 {
					return netguard.TLSInfo{Chain: []*x509.Certificate{validLeaf}, Verified: true}, nil
				}
				return netguard.TLSInfo{}, context.DeadlineExceeded
			},
		}
		res, err := (Certificate{d: d1, now: func() time.Time { return now }}).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Unknown || res.Reason != "incomplete_observations" {
			t.Fatalf("partial clean: %+v %v", res, err)
		}

		// ip1 expired, ip2 timeout -> keeps FAIL cert-expired + partial observation.
		d2 := &fakeDialer{
			res: netguard.Resolution{Addresses: []netip.Addr{ip1, ip2}},
			handshakeFn: func(addr netip.Addr) (netguard.TLSInfo, error) {
				if addr == ip1 {
					return netguard.TLSInfo{Chain: []*x509.Certificate{expired}, Verified: false}, nil
				}
				return netguard.TLSInfo{}, context.DeadlineExceeded
			},
		}
		res, err = (Certificate{d: d2, now: func() time.Time { return now }}).Run(context.Background(), netguard.Handle{}, target)
		if err != nil || res.State != findings.Fail || !slices.Contains(findingKeys(res), "cert-expired") ||
			res.Observations[1].Status != findings.Incomplete || res.Observations[1].Reason != "timeout" {
			t.Fatalf("partial finding: %+v %v", res, err)
		}

		// Blocked target -> error.
		d3 := &fakeDialer{res: netguard.Resolution{Blocked: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}
		if _, err := NewCertificate(d3).Run(context.Background(), netguard.Handle{}, target); err == nil {
			t.Fatal("expected error for blocked target")
		}
	})
}

func TestCABForumSchedule(t *testing.T) {
	cases := []struct {
		issued time.Time
		want   int
	}{
		{time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC), 398},
		{time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200},
		{time.Date(2027, 3, 14, 23, 59, 59, 0, time.UTC), 200},
		{time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), 100},
		{time.Date(2029, 3, 14, 23, 59, 59, 0, time.UTC), 100},
		{time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC), 47},
	}
	for _, tc := range cases {
		if got := cabForumMaxDays(tc.issued); got != tc.want {
			t.Fatalf("issued=%s: got %d want %d", tc.issued, got, tc.want)
		}
	}
}

func TestProtocolStates(t *testing.T) {
	const target = "example.com"
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")

	run := func(probes map[uint16]netguard.Probe, probeErrs map[uint16]error) (engine.Result, []netip.Addr, error) {
		d := &fakeDialer{
			res:       netguard.Resolution{Addresses: []netip.Addr{ip1, ip2}},
			probes:    probes,
			probeErrs: probeErrs,
		}
		res, err := NewProtocols(d).Run(context.Background(), netguard.Handle{}, target)
		return res, d.seenAddrs, err
	}

	t.Run("pass modern only and samples first address only", func(t *testing.T) {
		res, seen, err := run(map[uint16]netguard.Probe{
			0x0301: {Version: 0x0301, Negotiation: netguard.RejectedByServer, Verification: netguard.NotEvaluated},
			0x0302: {Version: 0x0302, Negotiation: netguard.RejectedByServer, Verification: netguard.NotEvaluated},
			0x0303: {Version: 0x0303, Negotiation: netguard.Accepted, Verification: netguard.Verified},
			0x0304: {Version: 0x0304, Negotiation: netguard.Accepted, Verification: netguard.Verified},
		}, nil)
		if err != nil || res.State != findings.Pass || slices.Contains(seen, ip2) {
			t.Fatalf("got %+v seen=%v err=%v", res, seen, err)
		}
	})

	t.Run("legacy accepted even when verification untrusted", func(t *testing.T) {
		res, _, err := run(map[uint16]netguard.Probe{
			0x0301: {Version: 0x0301, Negotiation: netguard.Accepted, Verification: netguard.Untrusted},
			0x0302: {Version: 0x0302, Negotiation: netguard.Accepted, Verification: netguard.Expired},
			0x0303: {Version: 0x0303, Negotiation: netguard.Accepted, Verification: netguard.Verified},
			0x0304: {Version: 0x0304, Negotiation: netguard.Accepted, Verification: netguard.Verified},
		}, nil)
		if err != nil || res.State != findings.Fail {
			t.Fatalf("got %+v %v", res, err)
		}
		keys := findingKeys(res)
		if !slices.Contains(keys, "tls10-accepted") || !slices.Contains(keys, "tls11-accepted") {
			t.Fatalf("keys=%v", keys)
		}
	})

	t.Run("no modern tls vs tls13 missing vs inconclusive", func(t *testing.T) {
		res, _, err := run(map[uint16]netguard.Probe{
			0x0301: {Version: 0x0301, Negotiation: netguard.RejectedByServer},
			0x0302: {Version: 0x0302, Negotiation: netguard.RejectedByServer},
			0x0303: {Version: 0x0303, Negotiation: netguard.RejectedByServer},
			0x0304: {Version: 0x0304, Negotiation: netguard.RejectedByServer},
		}, nil)
		if err != nil || res.State != findings.Fail || !slices.Equal(findingKeys(res), []string{"no-modern-tls"}) {
			t.Fatalf("no-modern-tls: %+v %v", res, err)
		}

		res, _, err = run(map[uint16]netguard.Probe{
			0x0301: {Version: 0x0301, Negotiation: netguard.RejectedByServer},
			0x0302: {Version: 0x0302, Negotiation: netguard.RejectedByServer},
			0x0303: {Version: 0x0303, Negotiation: netguard.Accepted, Verification: netguard.Verified},
			0x0304: {Version: 0x0304, Negotiation: netguard.RejectedByServer},
		}, nil)
		if err != nil || res.State != findings.Warning || !slices.Equal(findingKeys(res), []string{"tls13-not-supported"}) {
			t.Fatalf("tls13-not-supported: %+v %v", res, err)
		}

		res, _, err = run(map[uint16]netguard.Probe{
			0x0301: {Version: 0x0301, Negotiation: netguard.Inconclusive},
			0x0302: {Version: 0x0302, Negotiation: netguard.RejectedByServer},
			0x0303: {Version: 0x0303, Negotiation: netguard.Accepted},
			0x0304: {Version: 0x0304, Negotiation: netguard.Accepted},
		}, nil)
		if err != nil || res.State != findings.Unknown || res.Reason != "inconclusive_tls_negotiation" {
			t.Fatalf("inconclusive: %+v %v", res, err)
		}

		res, _, err = run(map[uint16]netguard.Probe{
			0x0301: {Version: 0x0301, Negotiation: netguard.RejectedByServer},
			0x0302: {Version: 0x0302, Negotiation: netguard.RejectedByServer},
			0x0303: {Version: 0x0303, Negotiation: netguard.Accepted},
		}, map[uint16]error{0x0304: context.DeadlineExceeded})
		if err != nil || res.State != findings.Unknown || res.Reason != "inconclusive_tls_negotiation" {
			t.Fatalf("probe error should yield UNKNOWN: %+v %v", res, err)
		}
	})

	t.Run("registry accepts tls checks", func(t *testing.T) {
		d := &fakeDialer{}
		reg, err := engine.NewRegistry(
			engine.Registration{ID: "tls.certificate", Check: NewCertificate(d)},
			engine.Registration{ID: "tls.protocols", Check: NewProtocols(d)},
		)
		if err != nil || len(reg.Checks()) != 2 {
			t.Fatalf("register tls: %v", err)
		}
	})
}
