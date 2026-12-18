package netguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
)

// P4: one handshake pinned to one TLS version. Negotiation and certificate
// verification are separate results, and nothing but the handshake is sent.

var versions = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}

func certFor(t *testing.T, name string, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// peer is a loopback listener. data counts application bytes read after a
// completed handshake, and closed the connections the client has ended.
type peer struct {
	target
	data, closed atomic.Int32
}

func listenFor(t *testing.T, serve func(*peer, net.Conn), listen ...string) *peer {
	t.Helper()
	requireIsolatedFixture(t)
	l, err := net.Listen("tcp", append(listen, "127.0.0.1:0")[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p := &peer{}
	p.port, p.roots = netip.MustParseAddrPort(l.Addr().String()).Port(), x509.NewCertPool()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.accepted.Add(1)
			go func() {
				defer c.Close()
				serve(p, c)
				p.closed.Add(1)
			}()
		}
	}()
	return p
}

func tlsPeer(t *testing.T, config *tls.Config, roots *x509.CertPool, listen ...string) *peer {
	t.Helper()
	requireIsolatedFixture(t)
	p := listenFor(t, func(p *peer, raw net.Conn) {
		c := tls.Server(raw, config)
		if c.Handshake() != nil {
			_, _ = io.Copy(io.Discard, raw)
			return
		}
		n, _ := io.Copy(io.Discard, c)
		p.data.Add(int32(n))
	}, listen...)
	p.roots = roots
	return p
}

func serving(t *testing.T, low, high uint16) *peer {
	t.Helper()
	cert, roots := certFor(t, app, time.Now().Add(time.Hour))
	return tlsPeer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: low, MaxVersion: high}, roots)
}

// answering reads the ClientHello and replies with fixed bytes.
func answering(t *testing.T, reply []byte) *peer {
	t.Helper()
	return listenFor(t, func(_ *peer, c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = c.Write(reply)
		_, _ = io.Copy(io.Discard, c)
	})
}

func alertRecord(code byte) []byte { return []byte{21, 3, 1, 0, 2, 2, code} }

// helloAt12 is a ServerHello choosing TLS 1.2, whatever was offered.
func helloAt12() []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0xc0, 0x2b, 0)
	message := append([]byte{2, 0, 0, byte(len(body))}, body...)
	return append([]byte{22, 3, 3, 0, byte(len(message))}, message...)
}

func probe(g *Guard, h Handle, version uint16) (Probe, error) {
	return g.HandshakeAt(context.Background(), h, loopback, version)
}

// probeRecords checks the probe's own fields and then the shared record rules.
func probeRecords(t *testing.T, fs *fakeStore, version string, negotiation Negotiation, verification Verification) []string {
	t.Helper()
	steps, records := actions(fs)
	var rest []map[string]string
	for _, r := range records {
		c := maps.Clone(r)
		if r["action"] == "tls" {
			if r["version"] != version {
				t.Errorf("version: %v", r)
			}
			if r["outcome"] != "" && (r["negotiation"] != string(negotiation) || r["verification"] != string(verification)) {
				t.Errorf("result: %v", r)
			}
			delete(c, "version")
			delete(c, "negotiation")
			delete(c, "verification")
		}
		rest = append(rest, c)
	}
	checkRecords(t, rest)
	return steps
}

func TestEachVersionIsPinnedAndNegotiated(t *testing.T) {
	requireIsolatedFixture(t)
	names := []string{"1.0", "1.1", "1.2", "1.3"}
	for i, v := range versions {
		for j, only := range versions {
			s := serving(t, only, only)
			g, fs, h := reaching(t, &s.target)
			got, err := probe(g, h, v)
			if err != nil {
				t.Fatal(names[i], names[j], err)
			}
			if i != j {
				if got.Negotiation != RejectedByServer || got.Verification != NotEvaluated || got.CipherSuite != "" || got.Version != v {
					t.Errorf("%s against %s only: %+v", names[i], names[j], got)
				}
				probeRecords(t, fs, names[i], RejectedByServer, NotEvaluated)
				continue
			}
			if got.Negotiation != Accepted || got.Verification != Verified || got.CipherSuite == "" || got.Version != v {
				t.Errorf("%s: %+v", names[i], got)
			}
			want := []string{"tcp:intent", "tcp:connected", "tls:intent", "tls:verified"}
			if steps := probeRecords(t, fs, names[i], Accepted, Verified); !slices.Equal(steps, want) {
				t.Errorf("%s: %v", names[i], steps)
			}
		}
	}
}

// A server that offers everything still negotiates only what was asked for.
func TestTheMaximumIsPinnedToo(t *testing.T) {
	requireIsolatedFixture(t)
	s := serving(t, tls.VersionTLS10, tls.VersionTLS13)
	g, _, h := reaching(t, &s.target)
	for _, v := range versions {
		got, err := probe(g, h, v)
		if err != nil || got.Negotiation != Accepted {
			t.Fatal(v, got, err)
		}
		suite13 := strings.HasPrefix(got.CipherSuite, "TLS_AES") || strings.HasPrefix(got.CipherSuite, "TLS_CHACHA")
		if suite13 != (v == tls.VersionTLS13) {
			t.Errorf("asked for %x, got suite %s", v, got.CipherSuite)
		}
	}
}

func TestVerificationDoesNotChangeNegotiation(t *testing.T) {
	requireIsolatedFixture(t)
	soon, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	for name, c := range map[string]struct {
		version  uint16
		certName string
		notAfter time.Time
		trusted  bool
		chain    int
		want     Verification
	}{
		"untrusted legacy": {tls.VersionTLS10, app, soon, false, 1, Untrusted},
		"expired":          {tls.VersionTLS12, app, past, true, 1, Expired},
		"another name":     {tls.VersionTLS13, "other.example.net", soon, true, 1, HostnameMismatch},
		"chain too long":   {tls.VersionTLS12, app, soon, true, maxChain + 1, VerificationError},
	} {
		t.Run(name, func(t *testing.T) {
			requireIsolatedFixture(t)
			cert, roots := certFor(t, c.certName, c.notAfter)
			for len(cert.Certificate) < c.chain {
				cert.Certificate = append(cert.Certificate, cert.Certificate[0])
			}
			s := tlsPeer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: c.version, MaxVersion: c.version}, roots)
			g, _, h := reaching(t, &s.target)
			if !c.trusted {
				g.roots = x509.NewCertPool()
			}
			got, err := probe(g, h, c.version)
			if err != nil || got.Negotiation != Accepted || got.Verification != c.want {
				t.Fatalf("%+v %v", got, err)
			}
			if _, err := get(g, h); err == nil {
				t.Error("HTTP ran on a certificate the probe did not verify")
			}
			time.Sleep(100 * time.Millisecond)
			if n := s.data.Load(); n != 0 {
				t.Errorf("%d application bytes", n)
			}
		})
	}
}

func TestOnlyAVersionAlertIsARejection(t *testing.T) {
	requireIsolatedFixture(t)
	cert, roots := certFor(t, app, time.Now().Add(time.Hour))
	raw := func(reply []byte) func(*testing.T) *peer {
		return func(t *testing.T) *peer { return answering(t, reply) }
	}
	afterHello := func(end func(net.Conn)) func(*testing.T) *peer {
		return func(t *testing.T) *peer {
			return listenFor(t, func(_ *peer, c net.Conn) {
				_, _ = c.Read(make([]byte, 4096))
				end(c)
			})
		}
	}
	for name, c := range map[string]struct {
		peer    func(*testing.T) *peer
		version uint16
		want    Negotiation
	}{
		"version alert":        {raw(alertRecord(70)), tls.VersionTLS12, RejectedByServer},
		"older version chosen": {raw(helloAt12()), tls.VersionTLS13, RejectedByServer},
		"handshake failure":    {raw(alertRecord(40)), tls.VersionTLS12, Inconclusive},
		"internal error":       {raw(alertRecord(80)), tls.VersionTLS10, Inconclusive},
		"not TLS":              {raw([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")), tls.VersionTLS12, Inconclusive},
		"no shared cipher": {func(t *testing.T) *peer {
			return tlsPeer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12,
				CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}, roots)
		}, tls.VersionTLS12, Inconclusive},
		"reset":  {afterHello(func(c net.Conn) { _ = c.(*net.TCPConn).SetLinger(0) }), tls.VersionTLS12, Inconclusive},
		"closed": {afterHello(func(net.Conn) {}), tls.VersionTLS12, Inconclusive},
	} {
		t.Run(name, func(t *testing.T) {
			s := c.peer(t)
			g, fs, h := reaching(t, &s.target)
			got, err := probe(g, h, c.version)
			if err != nil || got.Negotiation != c.want || got.Verification != NotEvaluated || got.CipherSuite != "" {
				t.Fatalf("%+v %v", got, err)
			}
			_, records := actions(fs)
			last := records[len(records)-1]
			if last["outcome"] != "failed" || last["negotiation"] != string(c.want) {
				t.Errorf("%v", last)
			}
		})
	}
}

func TestSilenceAndCancellationAreInconclusive(t *testing.T) {
	requireIsolatedFixture(t)
	for name, c := range map[string]struct {
		ctx  func() (context.Context, context.CancelFunc)
		want error
		ends string // how the ledger says the handshake ended
	}{
		"deadline": {func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 300*time.Millisecond)
		}, context.DeadlineExceeded, "timeout"},
		"cancelled": {func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(300*time.Millisecond, cancel)
			return ctx, cancel
		}, context.Canceled, "cancelled"},
	} {
		s := answering(t, nil) // reads the hello, says nothing
		g, fs, h := reaching(t, &s.target)
		ctx, cancel := c.ctx()
		got, err := g.HandshakeAt(ctx, h, loopback, tls.VersionTLS12)
		cancel()
		if !errors.Is(err, c.want) || got.Negotiation != Inconclusive || got.Verification != NotEvaluated {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		time.Sleep(100 * time.Millisecond)
		if steps, _ := actions(fs); len(steps) != 4 || steps[3] != "tls:"+c.ends {
			t.Errorf("%s: %v", name, steps)
		}
		if s.closed.Load() != 1 {
			t.Errorf("%s: the connection was left open", name)
		}
	}
}

func TestEveryProbeClosesItsConnection(t *testing.T) {
	requireIsolatedFixture(t)
	s := serving(t, tls.VersionTLS12, tls.VersionTLS12)
	g, _, h := reaching(t, &s.target)
	for _, v := range versions {
		if _, err := probe(g, h, v); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if s.accepted.Load() != 4 || s.closed.Load() != 4 || s.data.Load() != 0 {
		t.Errorf("accepted=%d closed=%d data=%d", s.accepted.Load(), s.closed.Load(), s.data.Load())
	}
}

// A client that cannot offer the version sends nothing, and that is not the
// server's rejection. SSL 3.0 stands in: crypto/tls refuses it locally.
func TestLocalInabilityIsNotARejection(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	sent := &boundedConn{Conn: client, left: maxHandshake}
	err := tls.Client(sent, &tls.Config{ServerName: app, MinVersion: 0x0300, MaxVersion: 0x0300}).Handshake()
	if err == nil || sent.wrote {
		t.Fatal(err, sent.wrote)
	}
	if got := negotiationOf(err, sent.wrote); got != ClientCannotTest {
		t.Error(got)
	}
	if got := negotiationOf(io.EOF, true); got != Inconclusive {
		t.Error(got)
	}
}

func TestProbeRefusals(t *testing.T) {
	requireIsolatedFixture(t)
	s := serving(t, tls.VersionTLS12, tls.VersionTLS12)
	g, fs, h := reaching(t, &s.target)
	for _, v := range []uint16{0, 0x0300, 0x0305, 0xffff} {
		if got, err := probe(g, h, v); !errors.Is(err, ErrVersion) || got.Negotiation != Inconclusive {
			t.Errorf("%x: %+v %v", v, got, err)
		}
	}
	if _, err := g.HandshakeAt(context.Background(), h, netip.MustParseAddr("127.0.0.2"), tls.VersionTLS12); !errors.Is(err, ErrRefused) {
		t.Error("unpinned address:", err)
	}
	if _, err := probe(g, issue(t, g, "http.response", askA, askAAAA), tls.VersionTLS12); !errors.Is(err, ErrRefused) {
		t.Error("handle without tls:", err)
	}
	if steps, _ := actions(fs); s.accepted.Load() != 0 || steps != nil {
		t.Errorf("%d connections, %v", s.accepted.Load(), steps)
	}
	g.maxConnections = 1
	h = issue(t, g, "http.response", webOps...)
	if _, err := probe(g, h, tls.VersionTLS12); err != nil {
		t.Fatal(err)
	}
	if got, err := probe(g, h, tls.VersionTLS12); !errors.Is(err, ErrTargetBudget) || got.Negotiation != Inconclusive || s.accepted.Load() != 1 {
		t.Error("budget:", got, err, s.accepted.Load())
	}
}

func TestDestinationPolicyAppliesToProbes(t *testing.T) {
	requireIsolatedFixture(t)
	s := serving(t, tls.VersionTLS12, tls.VersionTLS12)
	g, _, h := reaching(t, &s.target)
	if _, err := g.Addresses(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	g.permit = func([]netip.Addr) bool { return false }
	if _, err := probe(g, h, tls.VersionTLS12); err == nil || s.accepted.Load() != 0 {
		t.Error(err, s.accepted.Load())
	}
}

func TestUnrecordedProbeStepsStopTheGuard(t *testing.T) {
	requireIsolatedFixture(t)
	for _, phase := range []string{"intent", "outcome"} {
		var got atomic.Int32
		s := listenFor(t, func(_ *peer, c net.Conn) {
			n, _ := io.Copy(io.Discard, c)
			got.Add(int32(n))
		})
		if phase == "outcome" {
			s = serving(t, tls.VersionTLS12, tls.VersionTLS12)
		}
		g, fs, h := reaching(t, &s.target)
		fs.failOn = func(_ string, data map[string]string) error {
			if data["action"] == "tls" && (data["outcome"] == "") == (phase == "intent") {
				return audit.ErrRecord
			}
			return nil
		}
		seen, err := probe(g, h, tls.VersionTLS12)
		if !errors.Is(err, audit.ErrRecord) || seen.Negotiation != Inconclusive || seen.CipherSuite != "" {
			t.Errorf("%s: %+v %v", phase, seen, err)
		}
		fs.mu.Lock()
		fs.failOn = nil
		fs.mu.Unlock()
		if _, err := probe(g, h, tls.VersionTLS12); !errors.Is(err, audit.ErrRecord) {
			t.Errorf("%s: a later probe: %v", phase, err)
		}
		time.Sleep(100 * time.Millisecond)
		if s.accepted.Load() != 1 || got.Load() != 0 {
			t.Errorf("%s: %d connections, %d bytes", phase, s.accepted.Load(), got.Load())
		}
	}
}

func TestNoProbeLeavesOnceAnAppendHasFailed(t *testing.T) {
	requireIsolatedFixture(t)
	s := serving(t, tls.VersionTLS12, tls.VersionTLS12)
	g, _, h := reaching(t, &s.target)
	l := hold(g)
	atDial, dial := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	g.permit = func([]netip.Addr) bool {
		if calls.Add(1) == 2 { // 1: the pinned answer; 2: at the connect
			close(atDial)
			<-dial
		}
		return true
	}
	got := make(chan error, 1)
	go func() { _, err := probe(g, h, tls.VersionTLS12); got <- err }()
	<-atDial
	release := l.fail(t, g)
	close(dial)
	time.Sleep(settle)
	if n := s.accepted.Load(); n != 0 {
		t.Errorf("%d connections left while the failure was being recorded", n)
	}
	release()
	if err := <-got; err == nil || s.accepted.Load() != 0 {
		t.Error(err, s.accepted.Load())
	}
}
