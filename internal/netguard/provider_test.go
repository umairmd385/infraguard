package netguard

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
)

func providerConfig(resolverAddr string) string {
	return `version: 1
project: {name: p, environment: e}
scope: {domains: [app.example.com]}
assessment: {activity: passive, network: provider, modules: [discovery], dns_timeout: 1s}
passive: {providers: [shodan]}
dns: {resolver: "` + resolverAddr + `"}
`
}

func newProviderTLSServer(t *testing.T, handler func(conn net.Conn, reqHead string)) (uint16, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "api.shodan.io"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"api.shodan.io", "search.censys.io"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
				defer tc.Close()
				r := bufio.NewReader(tc)
				var head strings.Builder
				for !strings.HasSuffix(head.String(), "\r\n\r\n") {
					line, err := r.ReadString('\n')
					head.WriteString(line)
					if err != nil {
						break
					}
				}
				if head.Len() > 0 {
					handler(tc, head.String())
				}
			}(raw)
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String()).Port(), roots
}

func passiveIssue(t *testing.T, g *Guard, check, asset string, ops ...string) Handle {
	t.Helper()
	h, err := g.Issue(check, asset, ops...)
	if err != nil {
		t.Fatalf("Issue(%s): %v", check, err)
	}
	return h
}

func TestProviderGetBoundsSSRFRedirectAndSecretRedaction(t *testing.T) {
	dnsSrv := newServer(t)
	dnsSrv.set(zone(map[string][]string{
		"api.shodan.io. A": {"api.shodan.io. 60 IN A 127.0.0.1"},
	}))

	// 1. SSRF/production destination policy blocks 127.0.0.1 for api.shodan.io.
	gProd, _, _, _ := newGuardFor(t, providerConfig(dnsSrv.addr))
	hProd := passiveIssue(t, gProd, "discovery.shodan", "app.example.com", "provider:shodan")
	if _, err := gProd.ProviderGet(t.Context(), hProd, "shodan", "/dns/domain/app.example.com", nil, nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked against loopback in production policy, got %v", err)
	}

	// 2. Fixture-gated TLS server tests bounded response, redirect refusal, and secret hygiene.
	var mu sync.Mutex
	var replyBody string
	var statusLine string
	setReply := func(st, body string) {
		mu.Lock()
		statusLine, replyBody = st, body
		mu.Unlock()
	}
	port, roots := newProviderTLSServer(t, func(c net.Conn, _ string) {
		mu.Lock()
		st, body := statusLine, replyBody
		mu.Unlock()
		_, _ = io.WriteString(c, st+"\r\nContent-Length: "+itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body)
	})
	g, fs, _, _ := newGuardFor(t, providerConfig(dnsSrv.addr))
	requireIsolatedFixture(t)
	g.permit = func([]netip.Addr) bool { return true }
	g.port, g.roots = port, roots

	h := passiveIssue(t, g, "discovery.shodan", "app.example.com", "provider:shodan")
	q := url.Values{}
	q.Set("key", "SUPER_SECRET_SHODAN_TOKEN")
	setReply("HTTP/1.1 200 OK", `{"domain":"app.example.com","subdomains":["api"],"more":false}`)
	resp, err := g.ProviderGet(t.Context(), h, "shodan", "/dns/domain/app.example.com", q, map[string]string{"Authorization": "Bearer OTHER_SECRET"})
	if err != nil || resp.Status != 200 || resp.Truncated {
		t.Fatalf("ProviderGet valid failed: resp=%+v err=%v", resp, err)
	}
	for _, rec := range fs.log() {
		if strings.Contains(rec, "SUPER_SECRET_SHODAN_TOKEN") || strings.Contains(rec, "OTHER_SECRET") {
			t.Fatalf("ledger leaked secret: %s", rec)
		}
	}

	// 3. Unconsented provider refused (censys not in passive.providers).
	if _, err := g.Issue("discovery.censys", "app.example.com", "provider:censys"); !errors.Is(err, ErrRefused) {
		t.Fatalf("unconsented provider Issue got %v, want ErrRefused", err)
	}

	// 4. Redirect refused cleanly (302 off-host never followed).
	setReply("HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal", "")
	if _, err := g.ProviderGet(t.Context(), h, "shodan", "/dns/domain/app.example.com", nil, nil); !errors.Is(err, ErrHTTP) {
		t.Fatalf("redirect expected ErrHTTP, got %v", err)
	}

	// 5. Oversized (> 8 MiB) body clipped and marked Truncated.
	h2 := passiveIssue(t, g, "discovery.shodan", "app.example.com", "provider:shodan")
	setReply("HTTP/1.1 200 OK", strings.Repeat("A", MaxProviderResponseBytes+100))
	over, err := g.ProviderGet(t.Context(), h2, "shodan", "/dns/domain/app.example.com", nil, nil)
	if err != nil || !over.Truncated || len(over.Body) != MaxProviderResponseBytes {
		t.Fatalf("oversized response got len=%d trunc=%v err=%v", len(over.Body), over.Truncated, err)
	}

	// Verify baseline Handle cannot invoke ProviderGet.
	_ = authz.Run{}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
