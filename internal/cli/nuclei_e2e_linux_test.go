//go:build linux

package cli

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

// The test binary is also the sandbox's init, as the released one is.
func TestMain(m *testing.M) {
	if handled, code := sandbox.EnterInit(os.Args); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// dropRequest as a page closes the connection instead of answering.
const dropRequest = "drop"

// e2eTarget is a TLS server that records what reached it.
type e2eTarget struct {
	port    uint16
	mu      sync.Mutex
	paths   []string
	strange []string // requests not as the command line should make them
}

const e2eName = "app.e2e.test"

func startE2ETarget(t *testing.T, addr netip.Addr, pages map[string]string) *e2eTarget {
	t.Helper()
	ln, err := net.Listen("tcp", netip.AddrPortFrom(addr, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	e := &e2eTarget{port: netip.MustParseAddrPort(ln.Addr().String()).Port()}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.paths = append(e.paths, r.URL.Path)
		// Asked of the name, or of the address alone for an address target.
		named := r.Host == e2eName && r.TLS.ServerName == e2eName
		byAddress := r.TLS.ServerName == "" && r.Host == ln.Addr().String()
		if r.Method != http.MethodGet || named == byAddress || r.UserAgent() != "InfraGuard" {
			e.strange = append(e.strange, r.Method+" "+r.Host+" "+r.TLS.ServerName+" "+r.UserAgent())
		}
		e.mu.Unlock()
		body, ok := pages[r.URL.Path]
		if ok && body == dropRequest {
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = c.Close()
			}
			return
		}
		if ok {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, body)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.TLS = &tls.Config{}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return e
}

// forbidden listens where no scan may connect.
func forbidden(t *testing.T, address string) *atomic.Int64 {
	t.Helper()
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	return &n
}

// auditE2E runs the audit of e2eName, resolved to addr, on one granted port, or
// with byAddress of addr itself.
func auditE2E(t *testing.T, binary string, addr netip.Addr, port uint16, byAddress bool) (findings.Report, string) {
	t.Helper()
	resolver, zone := startMockDNS(t)
	zone.mu.Lock()
	zone.recs[e2eName+". A"] = []dns.RR{mustRR(t, e2eName+". 60 IN A "+addr.String())}
	zone.mu.Unlock()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	doc := []byte("approval")
	sum := sha256.Sum256(doc)
	now := time.Now().UTC()
	one := netip.PrefixFrom(addr, addr.BitLen()).String()
	scope, assets := "domains: ["+e2eName+"]", e2eName
	if byAddress {
		scope, assets = "cidrs: ["+one+"]", ""
	}
	for name, body := range map[string]string{
		"doc.pdf": string(doc),
		"grants.yaml": `version: 1
grants:
  - id: GR-E2E
    activity: active
    network: private
    assets: [` + assets + `]
    cidrs: [` + one + `]
    ports: [` + strconv.Itoa(int(port)) + `]
    activities: [vuln-check-reviewed]
    not_before: ` + now.Add(-time.Hour).Format("2006-01-02T15:04:05Z") + `
    not_after: ` + now.Add(time.Hour).Format("2006-01-02T15:04:05Z") + `
    approved_by: "secops"
    reference: "E2E"
    document: doc.pdf
    document_sha256: ` + hex.EncodeToString(sum[:]) + `
`,
		"c.yaml": `version: 1
project: {name: nuclei-e2e, environment: test}
scope: {` + scope + `}
assessment: {activity: active, network: private, modules: [vuln-check], check_timeout: 2m, http_per_second: 5, per_target_http_per_second: 5}
authorization: {grants_file: grants.yaml, grant_id: GR-E2E}
dns: {resolver: "` + resolver + `"}
reporting: {output_directory: ./reports}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := env(nil)
	e.ScannerDirs = []string{filepath.Dir(binary)}
	code, out, diag := run(e, "audit", "--config", filepath.Join(dir, "c.yaml"))
	t.Logf("exit %d\n%s%s", code, out, diag)
	rep, err := findings.Decode(readLatestReport(t, filepath.Join(dir, "reports")))
	if err != nil {
		t.Fatal(err)
	}
	var ledger strings.Builder
	if err := filepath.WalkDir(filepath.Join(dir, "reports"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "audit.jsonl" {
			b, rerr := os.ReadFile(p)
			ledger.Write(b)
			return rerr
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return rep, ledger.String()
}

// initE2E scans a workspace exactly as init wrote it: nothing is edited.
func initE2E(t *testing.T, binary string, addr netip.Addr, port uint16) findings.Report {
	t.Helper()
	resolver, zone := startMockDNS(t)
	zone.mu.Lock()
	zone.recs[e2eName+". A"] = []dns.RR{mustRR(t, e2eName+". 60 IN A "+addr.String())}
	zone.mu.Unlock()
	root := workspaceRoot(t)
	ws, doc := filepath.Join(root, "ws"), filepath.Join(root, "approval.txt")
	if err := os.WriteFile(doc, []byte("approved"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := initEnv(nil)
	e.ScannerDirs = []string{filepath.Dir(binary)}
	code, out, diag := run(e, initArgs(ws, doc, "--scan-domain", e2eName,
		"--cidr", netip.PrefixFrom(addr, addr.BitLen()).String(),
		"--scan-port", strconv.Itoa(int(port)), "--dns-resolver", resolver)...)
	if code != ExitOK {
		t.Fatalf("init: exit %d\n%s%s", code, out, diag)
	}
	code, out, diag = run(e, "audit", "--config", filepath.Join(ws, "active.yaml"))
	t.Logf("exit %d\n%s%s", code, out, diag)
	rep, err := findings.Decode(readLatestReport(t, filepath.Join(ws, "reports", "active")))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// A real Nuclei, in the real sandbox, through the real egress proxy, against
// servers on this machine. It needs the reviewed binary and an address of this
// host that the destination policy permits a private grant: see ci.yml.
func TestNucleiEndToEnd(t *testing.T) {
	binary, address := os.Getenv("INFRAGUARD_E2E_NUCLEI"), os.Getenv("INFRAGUARD_E2E_ADDR")
	if binary == "" || address == "" {
		t.Skip("set INFRAGUARD_E2E_NUCLEI and INFRAGUARD_E2E_ADDR to run the real scanner")
	}
	addr := netip.MustParseAddr(address)

	planted := startE2ETarget(t, addr, map[string]string{
		"/.env":        "APP_KEY=base64:planted\nDB_PASSWORD=planted\n",
		"/.git/config": "[core]\n\trepositoryformatversion = 0\n",
		// Templates that stop at their first match.
		"/phpinfo.php": "PHP Version 8.0.0 PHP Extension",
		"/metrics":     "process_start_time_seconds 1\n",
		"/v2/api-docs": `{"swagger": "2.0"}`,
	})
	clean := startE2ETarget(t, addr, nil)
	// One request in the middle of a template gets no answer.
	dropping := startE2ETarget(t, addr, map[string]string{"/.env.bak": dropRequest})
	byAddress := startE2ETarget(t, addr, nil)
	ungranted := forbidden(t, netip.AddrPortFrom(addr, 0).String())
	loopback := forbidden(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), planted.port).String())

	for _, c := range []struct {
		name         string
		target       *e2eTarget
		state        findings.State
		ids          []string
		completeness string
		byAddress    bool
	}{
		{"planted", planted, findings.Warning, []string{"git-config", "laravel-env", "phpinfo-files", "prometheus-metrics", "swagger-api"}, findings.Complete, false},
		{"clean", clean, findings.Pass, nil, findings.Complete, false},
		{"a dropped request", dropping, findings.Unknown, nil, findings.Partial, false},
		{"by address", byAddress, findings.Pass, nil, findings.Complete, true},
	} {
		rep, ledger := auditE2E(t, binary, addr, c.target.port, c.byAddress)
		if len(rep.Checks) != 1 || rep.Checks[0].State != c.state || rep.Checks[0].Completeness != c.completeness {
			t.Fatalf("%s: %+v", c.name, rep.Checks)
		}
		var keys, want []string
		for _, f := range rep.Findings {
			keys = append(keys, f.Key)
			if f.Key == "nuclei:"+strconv.Itoa(int(c.target.port))+":laravel-env" && !strings.HasSuffix(f.Title, ": /.env") {
				t.Errorf("title %q does not say which file", f.Title)
			}
		}
		for _, id := range c.ids {
			want = append(want, "nuclei:"+strconv.Itoa(int(c.target.port))+":"+id)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, want) {
			t.Errorf("%s: findings %v, want %v", c.name, keys, want)
		}
		// A clean target is asked for every path but the two that need a name; a
		// match may end a template early.
		least := 125
		if c.state == findings.Warning {
			least = 30
		}
		c.target.mu.Lock()
		if n := len(c.target.paths); n < least || len(c.target.strange) > 0 {
			t.Errorf("%s: %d requests; unexpected %v", c.name, n, c.target.strange)
		}
		c.target.mu.Unlock()
		// Every connection the guard made is to the one granted address and port.
		granted, dialled, started := netip.AddrPortFrom(addr, c.target.port).String(), 0, false
		for line := range strings.Lines(ledger) {
			var rec struct {
				Type string            `json:"type"`
				Data map[string]string `json:"data"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatal(err)
			}
			if to := rec.Data["address"]; to != "" {
				dialled++
				if to != granted {
					t.Errorf("%s: connected to %s", c.name, to)
				}
			}
			started = started || rec.Type == "subprocess" && rec.Data["tool"] == "nuclei"
			if rec.Type == "blocked" {
				t.Errorf("%s: the proxy refused a request: %v", c.name, rec.Data)
			}
		}
		if dialled == 0 || !started {
			t.Errorf("%s: %d connections and started=%v on record", c.name, dialled, started)
		}
	}
	initialised := startE2ETarget(t, addr, map[string]string{"/.env": "APP_KEY=base64:planted\nDB_PASSWORD=planted\n"})
	rep := initE2E(t, binary, addr, initialised.port)
	if len(rep.Checks) != 1 || rep.Checks[0].State != findings.Warning || rep.Checks[0].Completeness != findings.Complete ||
		len(rep.Findings) != 1 || rep.Findings[0].Key != "nuclei:"+strconv.Itoa(int(initialised.port))+":laravel-env" {
		t.Errorf("a workspace from init: %+v %+v", rep.Checks, rep.Findings)
	}
	initialised.mu.Lock()
	if len(initialised.strange) > 0 {
		t.Errorf("a workspace from init: unexpected requests %v", initialised.strange)
	}
	initialised.mu.Unlock()

	if n, m := ungranted.Load(), loopback.Load(); n != 0 || m != 0 {
		t.Fatalf("connections outside the grant: %d to an ungranted port, %d to loopback", n, m)
	}
}
