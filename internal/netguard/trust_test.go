package netguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/findings"
)

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fixtureCA is the certificate newTarget serves; otherCA signs nothing here.
func fixtureCA() []byte {
	h := httptest.NewTLSServer(nil)
	defer h.Close()
	return certPEM(h.Certificate().Raw)
}

func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM(der)
}

// bundleAt writes content as a bundle in a directory only this user can write.
func bundleAt(t *testing.T, content []byte) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bundle.pem")
	if err := errors.Join(os.Chmod(dir, 0o700), os.WriteFile(path, content, 0o600), os.Chmod(path, 0o600)); err != nil {
		t.Fatal(err)
	}
	return path
}

// replace swaps the file atomically, as a package update does.
func replace(t *testing.T, path string, content []byte) {
	t.Helper()
	next := path + ".new"
	if err := errors.Join(os.WriteFile(next, content, 0o600), os.Chmod(next, 0o600), os.Rename(next, path)); err != nil {
		t.Fatal(err)
	}
}

func useSources(t *testing.T, sources ...trustSource) {
	t.Helper()
	old := trustSources
	trustSources = sources
	t.Cleanup(func() { trustSources = old })
}

func digestOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestProductionTrustSourcesAreFixed(t *testing.T) {
	want := []trustSource{
		{"debian-ca-certificates", "/etc/ssl/certs/ca-certificates.crt"},
		{"rhel-ca-trust", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"},
		{"suse-ca-bundle", "/var/lib/ca-certificates/ca-bundle.pem"},
	}
	if !slices.Equal(trustSources, want) {
		t.Fatalf("%v", trustSources)
	}
	for _, s := range want {
		if !findings.ValidTrustSource(s.id) {
			t.Errorf("the report refuses %s", s.id)
		}
	}
}

func TestTrustSnapshotIsTheBytesItWasReadFrom(t *testing.T) {
	a, b := fixtureCA(), otherCA(t)
	content := slices.Concat([]byte("# comment\n\n"), a, []byte("# another\r\n"), b)
	got, err := loadTrust([]trustSource{{"debian-ca-certificates", bundleAt(t, content)}})
	if err != nil {
		t.Fatal(err)
	}
	want := x509.NewCertPool()
	want.AppendCertsFromPEM(content)
	if got.source != "debian-ca-certificates" || got.sha256 != digestOf(content) || got.pool == nil || !got.pool.Equal(want) {
		t.Fatalf("%q %q", got.source, got.sha256)
	}
	again, err := loadTrust([]trustSource{{"debian-ca-certificates", bundleAt(t, slices.Concat(content, []byte("# x\n")))}})
	if err != nil || again.sha256 == got.sha256 {
		t.Fatalf("different bytes, same identity: %v", err)
	}
}

func TestUnusableTrustBundleFailsClosed(t *testing.T) {
	good := fixtureCA()
	bad := map[string][]byte{
		"empty":           {},
		"comments only":   []byte("# nothing\n"),
		"not PEM":         []byte("hello\n"),
		"text after":      slices.Concat(good, []byte("hello\n")),
		"text before":     slices.Concat([]byte("hello\n"), good),
		"truncated":       slices.Concat(good, good[:len(good)/2]),
		"other block":     slices.Concat(good, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})),
		"trusted block":   pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: []byte("x")}),
		"headers":         []byte(strings.Replace(string(good), "-----\n", "-----\nProc-Type: 4\n\n", 1)),
		"bad certificate": slices.Concat(good, certPEM([]byte("not DER"))),
		"too large":       slices.Concat(good, []byte("#"+strings.Repeat("x", maxTrustBytes)+"\n")),
		"too many":        []byte(strings.Repeat(string(good), maxTrustCerts+1)),
	}
	paths := map[string]string{}
	for name, content := range bad {
		paths[name] = bundleAt(t, content)
	}
	paths["missing"] = bundleAt(t, good) + ".absent"
	writable := bundleAt(t, good)
	shared := bundleAt(t, good)
	linked := bundleAt(t, good)
	symlink := bundleAt(t, good)
	if err := errors.Join(os.Chmod(writable, 0o620), os.Chmod(filepath.Dir(shared), 0o770),
		os.Link(linked, linked+".2"), os.Symlink(symlink, symlink+".l")); err != nil {
		t.Fatal(err)
	}
	paths["group writable"], paths["shared directory"], paths["hard link"] = writable, shared, linked
	paths["symbolic link"], paths["directory"] = symlink+".l", filepath.Dir(symlink)
	if os.Geteuid() != 0 {
		unreadable := bundleAt(t, good)
		if err := os.Chmod(unreadable, 0); err != nil {
			t.Fatal(err)
		}
		paths["unreadable"] = unreadable
	}
	for name, path := range paths {
		got, err := loadTrust([]trustSource{{"debian-ca-certificates", path}})
		if !errors.Is(err, ErrTrust) || got.pool != nil || got.sha256 != "" {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "bundle.pem") {
			t.Errorf("%s: the error names the path", name)
		}
	}
}

// The first source that exists is the selected one, usable or not.
func TestTrustSourcePrecedence(t *testing.T) {
	good := bundleAt(t, fixtureCA())
	absent := good + ".absent"
	got, err := loadTrust([]trustSource{{"debian-ca-certificates", absent}, {"rhel-ca-trust", good}})
	if err != nil || got.source != "rhel-ca-trust" {
		t.Fatalf("%q %v", got.source, err)
	}
	for name, first := range map[string]string{"empty": bundleAt(t, nil), "symbolic link": good + ".l"} {
		if name == "symbolic link" {
			if err := os.Symlink(good, first); err != nil {
				t.Fatal(err)
			}
		}
		got, err := loadTrust([]trustSource{{"debian-ca-certificates", first}, {"rhel-ca-trust", good}})
		if !errors.Is(err, ErrTrust) || got.pool != nil {
			t.Errorf("%s fell back to %q (%v)", name, got.source, err)
		}
	}
	for _, none := range [][]trustSource{nil, {{"debian-ca-certificates", absent}}} {
		if got, err := loadTrust(none); !errors.Is(err, ErrTrust) || got.pool != nil {
			t.Errorf("%v", err)
		}
	}
}

func TestOpenWithoutATrustSnapshotDoesNothing(t *testing.T) {
	d := newServer(t)
	run, _ := newRun(t, withResolver(d.addr))
	made := false
	old := createStore
	createStore = func(context.Context, string, string) (ledger, error) {
		made = true
		return nil, errors.New("unexpected")
	}
	t.Cleanup(func() { createStore = old })
	useSources(t, trustSource{"debian-ca-certificates", bundleAt(t, nil)})
	if g, err := Open(run, "unused"); !errors.Is(err, ErrTrust) || g != nil {
		t.Fatalf("%v", err)
	}
	if made {
		t.Error("storage was created")
	}
}

// trusting opens a guard whose roots come only from the snapshot of path.
func trusting(t *testing.T, s *target, path string) (*Guard, *fakeStore, *authz.Run, Handle) {
	t.Helper()
	requireIsolatedFixture(t)
	useSources(t, trustSource{"debian-ca-certificates", path})
	d := newServer(t)
	d.set(zone(map[string][]string{app + ". A": {app + ". 60 IN A 127.0.0.1"}}))
	g, fs, run, _ := newGuardFor(t, withResolver(d.addr))
	g.permit = func([]netip.Addr) bool { return true }
	g.port = s.port
	return g, fs, run, issue(t, g, "http.response", webOps...)
}

// verdicts is what each of the three verification paths says.
func verdicts(t *testing.T, g *Guard, h Handle) [3]bool {
	t.Helper()
	info, err := g.Handshake(context.Background(), h, loopback)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := g.HandshakeAt(context.Background(), h, loopback, 0x0304)
	if err != nil || probe.Negotiation != Accepted {
		t.Fatal(probe, err)
	}
	got, err := get(g, h)
	if err != nil && !errors.Is(err, ErrUntrusted) {
		t.Fatal(err)
	}
	return [3]bool{info.Verified, probe.Verification == Verified, got.Status == 200}
}

func TestAllThreePathsUseOneSnapshotForTheWholeRun(t *testing.T) {
	requireIsolatedFixture(t)
	for name, c := range map[string]struct {
		before, after []byte
		want          [3]bool
	}{
		"trusted, then removed": {fixtureCA(), otherCA(t), [3]bool{true, true, true}},
		"untrusted, then added": {otherCA(t), fixtureCA(), [3]bool{}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTarget(t, 1, reply(ok))
			path := bundleAt(t, c.before)
			g, _, _, h := trusting(t, s, path)
			if got := verdicts(t, g, h); got != c.want {
				t.Fatalf("%v", got)
			}
			replace(t, path, c.after)
			if got := verdicts(t, g, h); got != c.want {
				t.Errorf("the active run changed to %v", got)
			}
			if !c.want[2] && strings.Contains(s.requests(), "GET") {
				t.Errorf("sent %q without verification", s.requests())
			}
			// a new run takes the new bundle
			next, _, _, nh := trusting(t, s, path)
			if got := verdicts(t, next, nh); got == c.want || got[0] != got[1] || got[1] != got[2] {
				t.Errorf("a new run says %v", got)
			}
		})
	}
}

func TestConcurrentVerificationAgainstOneSnapshot(t *testing.T) {
	s := newTarget(t, 1, reply(ok))
	path := bundleAt(t, fixtureCA())
	g, _, _, h := trusting(t, s, path)
	other := otherCA(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			probe, err := g.HandshakeAt(context.Background(), h, loopback, 0x0303)
			if err != nil || probe.Verification != Verified {
				t.Error(probe, err)
			}
		}()
	}
	replace(t, path, other)
	wg.Wait()
}

// A root the host trusts but the snapshot does not is not trusted: no fallback
// and no union with the system pool.
func TestSystemRootsOutsideTheSnapshotAreNotTrusted(t *testing.T) {
	system, err := loadTrust(trustSources)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if err != nil {
		t.Fatal(err)
	}
	var root *x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			if _, err = c.Verify(x509.VerifyOptions{Roots: system.pool}); err == nil {
				root = c
				break
			}
		}
	}
	if root == nil {
		t.Fatal("no currently valid system root to test with")
	}
	useSources(t, trustSource{"debian-ca-certificates", bundleAt(t, otherCA(t))})
	g, _, _, _ := newGuard(t)
	if g.roots == nil {
		t.Fatal("nil roots mean the system pool")
	}
	var unknown x509.UnknownAuthorityError
	if _, err := root.Verify(x509.VerifyOptions{Roots: g.roots}); !errors.As(err, &unknown) {
		t.Fatalf("%v", err)
	}
}

func TestSnapshotIdentityIsRecordedAndPublished(t *testing.T) {
	content := otherCA(t)
	useSources(t, trustSource{"rhel-ca-trust", bundleAt(t, content)})
	g, fs, _, _ := newGuard(t)
	if len(fs.logged) == 0 || fs.logged[0]["trust_store"] != "rhel-ca-trust" || fs.logged[0]["trust_sha256"] != digestOf(content) {
		t.Fatalf("%v", fs.logged)
	}
	if _, err := g.Publish(findings.Report{TrustStore: "forged", TrustStoreSHA256: strings.Repeat("f", 64)}); err != nil {
		t.Fatal(err)
	}
	if len(fs.published) != 1 || fs.published[0].TrustStore != "rhel-ca-trust" || fs.published[0].TrustStoreSHA256 != digestOf(content) {
		t.Fatalf("%+v", fs.published)
	}
}

// Whatever is swapped in while a snapshot is being taken, its digest and its
// pool describe the same bytes.
func TestReplacementDuringSnapshotCannotSplitIdentity(t *testing.T) {
	a, b := fixtureCA(), otherCA(t)
	pools := map[string]*x509.CertPool{}
	for _, content := range [][]byte{a, b} {
		p := x509.NewCertPool()
		p.AppendCertsFromPEM(content)
		pools[digestOf(content)] = p
	}
	path := bundleAt(t, a)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				replace(t, path, [][]byte{a, b}[i%2])
			}
		}
	}()
	defer func() { close(stop); <-done }()
	taken := 0
	for range 500 {
		got, err := loadTrust([]trustSource{{"debian-ca-certificates", path}})
		if err != nil {
			continue // the file was replaced between open and fstat
		}
		taken++
		if want := pools[got.sha256]; want == nil || !got.pool.Equal(want) {
			t.Fatalf("digest %s does not describe the pool", got.sha256)
		}
	}
	if taken == 0 {
		t.Fatal("no snapshot was taken")
	}
}

// IG-M2-P5-M01: the PEM decoder skips ahead to a later block; the bundle
// parser must not let it.
func TestAMalformedOpeningBlockRefusesTheBundle(t *testing.T) {
	good := string(fixtureCA())
	const begin = "-----BEGIN CERTIFICATE-----\n"
	for name, content := range map[string]string{
		"junk then a block":      begin + "invalid-certificate-data\n" + good,
		"base64 then a block":    begin + "AAAA\n" + good,
		"begin twice":            begin + good,
		"another begin inside":   begin + "-----BEGIN PRIVATE KEY-----\n" + strings.TrimPrefix(good, begin),
		"foreign end inside":     strings.Replace(good, begin, begin+"-----END PRIVATE KEY-----\n", 1),
		"delimiter in a line":    strings.Replace(good, begin, begin+"AAAA-----\n", 1),
		"after a good block too": good + begin + "AAAA\n" + good,
	} {
		got, err := loadTrust([]trustSource{{"debian-ca-certificates", bundleAt(t, []byte(content))}})
		if !errors.Is(err, ErrTrust) || got.pool != nil {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}
