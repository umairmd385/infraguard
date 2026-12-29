package kubecollect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/clusterbind"
	"github.com/umairmd385/infraguard/internal/infra"
)

type testLife struct{ ctx context.Context }

func (l testLife) Check() error             { return l.ctx.Err() }
func (l testLife) Context() context.Context { return l.ctx }

func TestNativeCollectionIdentityAndScope(t *testing.T) {
	for _, tc := range []struct {
		name, user, uid                   string
		redirect, refuseRecord, malformed bool
		wantOK                            bool
	}{
		{name: "valid", user: "auditor", uid: "cluster-uid", wantOK: true},
		{name: "wrong user", user: "other", uid: "cluster-uid"},
		{name: "wrong cluster", user: "auditor", uid: "other"},
		{name: "redirect", user: "auditor", uid: "cluster-uid", redirect: true},
		{name: "ledger failed", user: "auditor", uid: "cluster-uid", refuseRecord: true},
		{name: "malformed", user: "auditor", uid: "cluster-uid", malformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				if r.Header.Get("Authorization") != "Bearer secret" {
					t.Error("missing token")
				}
				if tc.redirect {
					http.Redirect(w, r, "https://example.invalid/", http.StatusFound)
					return
				}
				if tc.malformed {
					fmt.Fprint(w, "not json")
					return
				}
				switch r.URL.Path {
				case "/apis/authentication.k8s.io/v1/selfsubjectreviews":
					if r.Method != http.MethodPost {
						t.Error("wrong method")
					}
					fmt.Fprintf(w, `{"status":{"userInfo":{"username":%q}}}`, tc.user)
				case "/api/v1/namespaces/kube-system":
					fmt.Fprintf(w, `{"metadata":{"uid":%q}}`, tc.uid)
				case "/api/v1/namespaces":
					fmt.Fprint(w, `{"items":[{"metadata":{"name":"default","labels":{}}}]}`)
				case "/api/v1/pods":
					fmt.Fprint(w, `{"items":[{"metadata":{"namespace":"default","name":"test"},"spec":{"containers":[{"securityContext":{"privileged":true}}]}}]}`)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			})
			ca, cert := testCertificate(t)
			endpoint := netip.MustParseAddrPort("127.0.0.1:443")
			listener := &pipeListener{ch: make(chan net.Conn), done: make(chan struct{})}
			server := &http.Server{Handler: handler}
			go func() {
				_ = server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
			}()
			defer server.Close()
			defer listener.Close()

			b := clusterbind.Binding{Endpoint: endpoint, ServerName: "example.com", CAPEM: string(ca), Token: "secret", Username: "auditor", ClusterUID: "cluster-uid"}
			var records []string
			record := func(op, decision string) error {
				records = append(records, op+":"+decision)
				if tc.refuseRecord {
					return errors.New("ledger failed")
				}
				return nil
			}
			c, authority, closeFn, err := newClient(b, testLife{context.Background()}, time.Second, record)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFn()
			transport := c.http.Transport.(*http.Transport)
			originalDial := transport.DialContext
			if _, err := originalDial(context.Background(), "tcp", "substitute.invalid:443"); err == nil {
				t.Fatal("accepted substituted endpoint")
			}
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != authority {
					return nil, errCollection
				}
				a, b := net.Pipe()
				select {
				case listener.ch <- b:
					return a, nil
				case <-ctx.Done():
					a.Close()
					b.Close()
					return nil, ctx.Err()
				}
			}

			raw, err := c.collect(context.Background(), authority, "prod")
			if (err == nil) != tc.wantOK {
				t.Fatalf("err=%v paths=%v records=%v", err, paths, records)
			}
			if tc.refuseRecord && len(paths) != 0 {
				t.Fatalf("request escaped failed ledger: %v", paths)
			}
			if (tc.user != "auditor" || tc.uid != "cluster-uid") && len(paths) > 2 {
				t.Fatalf("read after identity mismatch: %v", paths)
			}
			if tc.name == "wrong user" || tc.name == "wrong cluster" {
				want := "identity:failed"
				if tc.name == "wrong cluster" {
					want = "cluster_identity:failed"
				}
				if records[len(records)-1] != want {
					t.Fatalf("missing identity refusal: %v", records)
				}
			}
			if tc.wantOK {
				snap, err := infra.ParseK8sSnapshot(raw)
				if err != nil || len(snap.Workloads) != 1 || !snap.Workloads[0].Privileged {
					t.Fatalf("snapshot=%s err=%v", raw, err)
				}
				if len(records) != 8 {
					t.Fatalf("records=%v", records)
				}
				var v map[string]any
				if json.Unmarshal(raw, &v) != nil {
					t.Fatal("invalid snapshot")
				}
				workload := v["workloads"].([]any)[0].(map[string]any)
				if _, present := workload["automount_sa_token"]; present {
					t.Fatal("asserted an unobserved ServiceAccount default")
				}
			}
		})
	}
}

func TestRejectUnapprovedOperations(t *testing.T) {
	for _, x := range []struct{ op, method, path, body string }{
		{"pods", "DELETE", "/api/v1/pods?limit=500", ""},
		{"pods", "GET", "/api/v1/secrets?limit=500", ""},
		{"pods", "GET", "/api/v1/pods?limit=500&watch=true", ""},
		{"namespaces", "GET", "/api/v1/namespaces?limit=500&limit=500", ""},
		{"identity", "POST", "/api/v1/secrets", "{}"},
		{"unknown", "GET", "/api/v1/pods?limit=500", ""},
	} {
		if permitted(x.op, x.method, x.path, []byte(x.body)) {
			t.Errorf("permitted %+v", x)
		}
	}
}

func TestCancelledRunCannotSend(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := client{run: testLife{ctx}, record: func(string, string) error { t.Fatal("recorded admission after cancellation"); return nil }}
	if c.request(context.Background(), "unused", "cluster_identity", "GET", "/api/v1/namespaces/kube-system", nil, new(any)) == nil {
		t.Fatal("cancelled request succeeded")
	}
}

type pipeListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

func testCertificate(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestPinnedDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	dial := func(_ context.Context, network, addr string) (net.Conn, error) {
		calls++
		if network != "tcp" || addr != "192.0.2.1:443" {
			t.Fatalf("unexpected dial %s %s", network, addr)
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	pinned := pinnedDial(testLife{ctx}, "cluster.example:443", "192.0.2.1:443", dial)
	if _, err := pinned(ctx, "tcp", "other.example:443"); err == nil || calls != 0 {
		t.Fatal("substituted endpoint accepted")
	}
	c, err := pinned(ctx, "tcp", "cluster.example:443")
	if err != nil || calls != 1 {
		t.Fatal("pinned endpoint refused")
	}
	c.Close()
	cancel()
	if _, err := pinned(context.Background(), "tcp", "cluster.example:443"); err == nil || calls != 1 {
		t.Fatal("expired authorization dialed")
	}
}
