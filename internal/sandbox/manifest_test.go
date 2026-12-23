package sandbox

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func validEntryForHost(hashHex string) Entry {
	return Entry{
		Name:               "testtool",
		Version:            "1.0.0",
		Class:              "offline",
		Platform:           runtime.GOOS + "/" + runtime.GOARCH,
		SHA256:             hashHex,
		SourceURL:          "https://example.org/releases/testtool.tar.gz",
		VerificationMethod: "signed-checksum",
		License:            "Apache-2.0",
		Reviewer:           "security-review",
		ReviewedDate:       "2026-12-19",
	}
}

func makePrivateTempDir(t *testing.T) string {
	t.Helper()
	// Resolve symlinks on t.TempDir (e.g., /var -> /private/var on macOS) so
	// VerifyBinary's ancestor symlink check inspects only real directories.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("eval temp dir: %v", err)
	}
	dir := filepath.Join(base, "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	return dir
}

func writePrivateBinary(t *testing.T, dir, name string, data []byte, perm os.FileMode) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, perm); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	// WriteFile's mode is filtered by the umask; the tests need it exact.
	if err := os.Chmod(p, perm); err != nil {
		t.Fatalf("chmod binary: %v", err)
	}
	sum := sha256.Sum256(data)
	return p, hex.EncodeToString(sum[:])
}

func TestEmbeddedManifestValid(t *testing.T) {
	m, err := EmbeddedManifest()
	if err != nil {
		t.Fatalf("EmbeddedManifest() unexpected error: %v", err)
	}
	if m.Schema != 1 {
		t.Fatalf("got schema %d, want 1", m.Schema)
	}
	// One scanner is reviewed: Nuclei, on the one platform whose binary was
	// hashed. It is the user's to install. Nmap and ZAP stay out.
	if len(m.Entries) != 1 {
		t.Fatalf("entries: %+v", m.Entries)
	}
	e := m.Entries[0]
	if e.Name != "nuclei" || e.Version != "3.11.1" || e.Platform != "linux/amd64" || e.Class != "active" ||
		e.SHA256 != "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251" ||
		e.License != "MIT" || e.VerificationMethod != "tls-download-only" || !e.Enabled || !e.Optional {
		t.Fatalf("entry: %+v", e)
	}
}

func TestParseManifestValidation(t *testing.T) {
	validJSON := `{
  "schema": 1,
  "entries": [{
    "name": "trivy",
    "version": "0.60.0",
    "class": "offline",
    "platform": "linux/amd64",
    "sha256": "` + strings.Repeat("a", 64) + `",
    "source_url": "https://github.com/aquasecurity/trivy/releases/download/v0.60.0/trivy.tar.gz",
    "verification_method": "signed-checksum",
    "license": "Apache-2.0",
    "reviewer": "maintainer",
    "reviewed_date": "2026-12-19"
  }]
}`
	if _, err := ParseManifest([]byte(validJSON)); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if _, err := ParseManifest([]byte(strings.Replace(validJSON, `"offline"`, `"active"`, 1))); err != nil {
		t.Fatalf("active class rejected in M4-S: %v", err)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"wrong schema", `{"schema":2,"entries":[]}`},
		{"unknown field", `{"schema":1,"extra":true,"entries":[]}`},
		{"trailing json", `{"schema":1,"entries":[]}{}`},
		{"unknown class", strings.Replace(validJSON, `"offline"`, `"kernel"`, 1)},
		{"bad platform", strings.Replace(validJSON, `"linux/amd64"`, `"darwin/arm64"`, 1)},
		{"bad sha256", strings.Replace(validJSON, strings.Repeat("a", 64), `"not-hex"`, 1)},
		{"http source url", strings.Replace(validJSON, "https://", "http://", 1)},
		{"credentialed source url", strings.Replace(validJSON, "https://github.com", "https://user:pass@github.com", 1)},
		{"duplicate entry", `{
  "schema": 1,
  "entries": [
    {"name":"t","version":"1","class":"passive","platform":"linux/arm64","sha256":"` + strings.Repeat("b", 64) + `","source_url":"https://example.org/t","verification_method":"upstream-signature","license":"MIT","reviewer":"r","reviewed_date":"2026-12-19"},
    {"name":"t","version":"2","class":"passive","platform":"linux/arm64","sha256":"` + strings.Repeat("c", 64) + `","source_url":"https://example.org/t2","verification_method":"upstream-signature","license":"MIT","reviewer":"r","reviewed_date":"2026-12-19"}
  ]
}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest([]byte(tc.raw))
			if !errors.Is(err, ErrManifest) {
				t.Fatalf("got err=%v, want ErrManifest", err)
			}
		})
	}
}

func TestValidateDataArg(t *testing.T) {
	for _, good := range []string{"scan.tf", "/input/config.yaml", "example.com"} {
		if err := ValidateDataArg(good); err != nil {
			t.Fatalf("ValidateDataArg(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{"", "-", "--format=json", "-v", "bad\x00arg", "line\nbreak", "cr\rarg", "del\x7f"} {
		if err := ValidateDataArg(bad); !errors.Is(err, ErrInjection) {
			t.Fatalf("ValidateDataArg(%q) got err=%v, want ErrInjection", bad, err)
		}
	}
}

func TestVerifyBinarySecurityChecks(t *testing.T) {
	dir := makePrivateTempDir(t)
	goodPath, goodHash := writePrivateBinary(t, dir, "good", []byte("#!/bin/sh\nexit 0\n"), 0o700)
	entry := validEntryForHost(goodHash)

	f, err := VerifyBinary(entry, goodPath)
	if err != nil {
		t.Fatalf("VerifyBinary(good) failed: %v", err)
	}
	_ = f.Close()

	// Tampered contents
	badPath, _ := writePrivateBinary(t, dir, "tampered", []byte("corrupted"), 0o700)
	if _, err := VerifyBinary(entry, badPath); !errors.Is(err, ErrTampered) {
		t.Fatalf("tampered file got err=%v, want ErrTampered", err)
	}

	// Empty file
	emptyPath, emptyHash := writePrivateBinary(t, dir, "empty", nil, 0o700)
	if _, err := VerifyBinary(validEntryForHost(emptyHash), emptyPath); !errors.Is(err, ErrTampered) {
		t.Fatalf("empty file got err=%v, want ErrTampered", err)
	}

	// Relative path
	if _, err := VerifyBinary(entry, "relative/good"); !errors.Is(err, ErrTampered) {
		t.Fatalf("relative path got err=%v, want ErrTampered", err)
	}

	// Symlink binary
	linkPath := filepath.Join(dir, "link")
	if err := os.Symlink(goodPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := VerifyBinary(entry, linkPath); !errors.Is(err, ErrTampered) {
		t.Fatalf("symlink binary got err=%v, want ErrTampered", err)
	}

	// Symlinked ancestor directory
	symDir := filepath.Join(filepath.Dir(dir), "symdir")
	if err := os.Symlink(dir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := VerifyBinary(entry, filepath.Join(symDir, "good")); !errors.Is(err, ErrTampered) {
		t.Fatalf("symlinked parent dir got err=%v, want ErrTampered", err)
	}

	// Group/world-writable binary
	wwPath, wwHash := writePrivateBinary(t, dir, "writable", []byte("exec"), 0o755)
	if err := os.Chmod(wwPath, 0o777); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := VerifyBinary(validEntryForHost(wwHash), wwPath); !errors.Is(err, ErrTampered) {
		t.Fatalf("world-writable binary got err=%v, want ErrTampered", err)
	}
}

func TestConstructEnvAndLimits(t *testing.T) {
	env, err := ConstructEnv(map[string]string{"SCANNER_MODE": "strict"})
	if err != nil {
		t.Fatalf("ConstructEnv valid failed: %v", err)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"HOME=/scratch", "TMPDIR=/scratch", "PATH=/bin", "LC_ALL=C", "SCANNER_MODE=strict"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in env %v", want, env)
		}
	}

	for _, key := range []string{"GODEBUG", "HTTP_PROXY", "HTTPS_PROXY", "LD_PRELOAD", "LD_CUSTOM", "INFRAGUARD_API_KEY", "HOME", "PATH", "BAD=KEY"} {
		if _, err := ConstructEnv(map[string]string{key: "x"}); !errors.Is(err, ErrInjection) {
			t.Fatalf("key %q got err=%v, want ErrInjection", key, err)
		}
	}

	if _, err := normalizeLimits(Limits{StdoutBytes: MaxStdoutBytes + 1}); !errors.Is(err, ErrManifest) {
		t.Fatalf("oversized stdout limit expected ErrManifest, got %v", err)
	}
	if _, err := normalizeLimits(Limits{ScratchBytes: MaxScratchBytes + 1}); !errors.Is(err, ErrManifest) {
		t.Fatalf("oversized scratch limit expected ErrManifest, got %v", err)
	}
	if _, err := normalizeLimits(Limits{Procs: MaxProcs + 1}); !errors.Is(err, ErrManifest) {
		t.Fatalf("oversized procs limit expected ErrManifest, got %v", err)
	}
}

func TestBoundedWriter(t *testing.T) {
	killed := 0
	bw := &boundedWriter{
		limit:      5,
		onOverflow: func() { killed++ },
	}
	if n, err := bw.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("first write failed: n=%d err=%v", n, err)
	}
	if _, err := bw.Write([]byte("def")); !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("overflow write got err=%v, want ErrOutputLimit", err)
	}
	if !bw.Overflowed() || killed != 1 {
		t.Fatalf("expected overflow=true killed=1, got overflow=%v killed=%d", bw.Overflowed(), killed)
	}
	if string(bw.Bytes()) != "abc" {
		t.Fatalf("got retained bytes %q, want abc", bw.Bytes())
	}
}

func TestRunnerValidationAndNonLinuxFailClosed(t *testing.T) {
	dir := makePrivateTempDir(t)
	binPath, hashHex := writePrivateBinary(t, dir, "tool", []byte("binary"), 0o700)
	entry := validEntryForHost(hashHex)

	r := Runner{Record: func(Start) error { return nil }}
	_, err := r.Run(context.Background(), Spec{
		Entry:    entry,
		HostPath: binPath,
		DataArgs: []string{"--injected"},
	})
	if !errors.Is(err, ErrInjection) {
		t.Fatalf("injected arg got err=%v, want ErrInjection", err)
	}

	_, err = r.Run(context.Background(), Spec{
		Entry:    entry,
		HostPath: binPath,
		Timeout:  MaxTimeout + time.Second,
	})
	if !errors.Is(err, ErrManifest) {
		t.Fatalf("excessive timeout got err=%v, want ErrManifest", err)
	}

	if runtime.GOOS != "linux" {
		_, err = r.Run(context.Background(), Spec{
			Entry:    entry,
			HostPath: binPath,
		})
		if !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatalf("non-Linux host got err=%v, want ErrUnsupportedPlatform", err)
		}
	}
}

func TestManifestSigningEnablementAndLicenseAllowlist(t *testing.T) {
	badLic := `{"schema":1,"entries":[{"name":"t","version":"1","class":"offline","platform":"linux/amd64","sha256":"` + strings.Repeat("a", 64) + `","source_url":"https://example.org/t","verification_method":"signed-checksum","license":"GPL-3.0-only","reviewer":"r","reviewed_date":"2026-12-20","enabled":true}]}`
	if _, err := ParseManifest([]byte(badLic)); !errors.Is(err, ErrManifest) {
		t.Fatalf("copyleft license expected ErrManifest, got %v", err)
	}

	raw := []byte(`{"schema":1,"entries":[{"name":"tool","version":"1.0","upstream_tag":"v1.0","class":"active","platform":"` + runtime.GOOS + `/` + runtime.GOARCH + `","sha256":"` + strings.Repeat("b", 64) + `","source_url":"https://example.org/tool","verification_method":"upstream-signature","license":"MIT","reviewer":"sec","reviewed_date":"2026-12-20","enabled":false}]}`)
	if runtime.GOOS != "linux" {
		// ParseManifest platformRe restricts linux/amd64 or linux/arm64 cleanly.
		raw = []byte(`{"schema":1,"entries":[{"name":"tool","version":"1.0","upstream_tag":"v1.0","class":"active","platform":"linux/amd64","sha256":"` + strings.Repeat("b", 64) + `","source_url":"https://example.org/tool","verification_method":"upstream-signature","license":"MIT","reviewer":"sec","reviewed_date":"2026-12-20","enabled":false}]}`)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex, sigHex, err := SignManifest(raw, hex.EncodeToString(priv))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifestSignature(raw, pubHex, sigHex); err != nil {
		t.Fatalf("VerifyManifestSignature failed: %v", err)
	}
	tampered := strings.Replace(string(raw), `"enabled":false`, `"enabled":true`, 1)
	if err := VerifyManifestSignature([]byte(tampered), pubHex, sigHex); !errors.Is(err, ErrTampered) {
		t.Fatalf("tampered manifest expected ErrTampered, got %v", err)
	}

	dir := makePrivateTempDir(t)
	_, h := writePrivateBinary(t, dir, "tool", []byte("bin"), 0o700)
	m := Manifest{
		Schema: 1,
		Entries: []Entry{{
			Name:               "tool",
			Version:            "1.0",
			Class:              "offline",
			Platform:           runtime.GOOS + "/" + runtime.GOARCH,
			SHA256:             h,
			SourceURL:          "https://example.org/tool",
			VerificationMethod: "signed-checksum",
			License:            "MIT",
			Reviewer:           "sec",
			ReviewedDate:       "2026-12-20",
			Enabled:            false,
		}},
	}
	if runtime.GOOS == "linux" {
		if _, _, status := LookupVerifiedBinary(m, "tool", "offline", []string{dir}); status != "binary_disabled" {
			t.Fatalf("disabled binary status=%q, want binary_disabled", status)
		}
		m.Entries[0].Enabled = true
		if _, _, status := LookupVerifiedBinary(m, "tool", "offline", []string{dir}); status != "enabled" {
			t.Fatalf("enabled binary status=%q, want enabled", status)
		}
	}
}
