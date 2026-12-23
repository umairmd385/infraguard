package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/sandbox"
)

func doctorManifest(t *testing.T, content string, enabled bool) (sandbox.Manifest, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if content != "" {
		if err := os.WriteFile(filepath.Join(dir, "gitleaks"), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256([]byte("reviewed"))
	return sandbox.Manifest{Schema: 1, Entries: []sandbox.Entry{{
		Name: "gitleaks", Version: "8.0.0", Class: "offline", Platform: runtime.GOOS + "/" + runtime.GOARCH,
		SHA256: hex.EncodeToString(sum[:]), SourceURL: "https://example.org/gitleaks",
		VerificationMethod: "signed-checksum", License: "MIT", Reviewer: "r", ReviewedDate: "2026-12-20",
		Enabled: enabled,
	}}}, dir
}

func TestDoctorVerifiesScannerBinaries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("manifest platforms are linux only")
	}
	// A host without the optional scanner of the embedded manifest is healthy.
	absent := env(nil)
	absent.ScannerDirs = []string{t.TempDir()}
	want := "the manifest has no entry for this platform"
	if runtime.GOARCH == "amd64" {
		want = "off  scanner nuclei 3.11.1: missing (optional; not installed)"
	}
	if code, out, _ := run(absent, "doctor"); code != ExitOK || !strings.Contains(out, want) {
		t.Fatalf("embedded manifest: code=%d out=%s", code, out)
	}
	empty := env(nil)
	empty.Scanners = func() (sandbox.Manifest, error) { return sandbox.Manifest{Schema: 1}, nil }
	if code, out, _ := run(empty, "doctor"); code != ExitOK || !strings.Contains(out, "manifest is empty") {
		t.Fatalf("empty manifest: code=%d out=%s", code, out)
	}
	// An optional scanner that is there and is not the reviewed one still fails.
	m, dir := doctorManifest(t, "changed", true)
	m.Entries[0].Optional = true
	wrong := env(nil)
	wrong.Scanners, wrong.ScannerDirs = func() (sandbox.Manifest, error) { return m, nil }, []string{dir}
	if code, out, _ := run(wrong, "doctor"); code != ExitUnmet || !strings.Contains(out, "FAIL scanner gitleaks 8.0.0: mismatch") {
		t.Fatalf("optional mismatch: code=%d out=%s", code, out)
	}
	for name, c := range map[string]struct {
		content string
		enabled bool
		code    int
		want    string
	}{
		"ok":                {"reviewed", true, ExitOK, "ok   scanner gitleaks 8.0.0: ok"},
		"missing":           {"", true, ExitUnmet, "FAIL scanner gitleaks 8.0.0: missing"},
		"mismatch":          {"changed", true, ExitUnmet, "FAIL scanner gitleaks 8.0.0: mismatch"},
		"disabled mismatch": {"changed", false, ExitOK, "off  scanner gitleaks 8.0.0: mismatch (disabled)"},
	} {
		m, dir := doctorManifest(t, c.content, c.enabled)
		e := env(nil)
		e.Scanners = func() (sandbox.Manifest, error) { return m, nil }
		e.ScannerDirs = []string{dir}
		if code, out, _ := run(e, "doctor"); code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%s: code=%d out=%s", name, code, out)
		}
	}
}

func TestRootIsWarnedForBuiltInChecksOnly(t *testing.T) {
	for activity, want := range map[string]bool{
		"baseline": true, "cloud": true, "kubernetes": true, "host": true, "passive": true,
		"active": false, "repository": false,
	} {
		for _, euid := range []int{0, 1000} {
			var b strings.Builder
			warnRoot(Env{Geteuid: func() int { return euid }}, activity, func(f string, _ ...any) { b.WriteString(f) })
			if got := strings.Contains(b.String(), "root"); got != (want && euid == 0) {
				t.Errorf("%s euid=%d: warned=%v", activity, euid, got)
			}
		}
	}
}

func TestScannerRunnerRecordsAndSharesTheCanary(t *testing.T) {
	c := &sandbox.Canary{}
	r := scannerRunner(nil, c)
	if r.Record == nil || r.Canary != c {
		t.Fatal("a scanner could start unrecorded or unproven")
	}
}
