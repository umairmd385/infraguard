package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAMistypedCommandIsSuggested(t *testing.T) {
	for typo, want := range map[string]string{
		"inti": "init", "ini": "init", "audti": "audit", "doctr": "doctor", "uninstal": "uninstall", "verison": "version",
	} {
		code, out, errs := run(env(nil), typo)
		if code != ExitInvalid || out != "" || !strings.Contains(errs, "did you mean: infraguard "+want) {
			t.Errorf("%s: code=%d errs=%q", typo, code, errs)
		}
		if strings.Contains(errs, typo+" ") || strings.Contains(errs, "usage:") {
			t.Errorf("%s: echoed input or printed the whole usage: %q", typo, errs)
		}
	}
	// Nothing close: the usage, and no guess.
	if code, _, errs := run(env(nil), "frobnicate"); code != ExitInvalid || strings.Contains(errs, "did you mean") || !strings.Contains(errs, "usage:") {
		t.Errorf("code=%d errs=%q", code, errs)
	}
}

func TestUninstallRemovesOnlyTheBinary(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin", "infraguard")
	ws := filepath.Join(home, "infraguard-workspaces")
	for _, dir := range []string{filepath.Dir(bin), ws} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := env(map[string]string{"HOME": home})
	e.Executable = func() (string, error) { return bin, nil }

	code, out, errs := run(e, "uninstall")
	if code != ExitOK || errs != "" {
		t.Fatalf("code=%d errs=%q", code, errs)
	}
	if _, err := os.Lstat(bin); !os.IsNotExist(err) {
		t.Errorf("binary still there: %v", err)
	}
	if _, err := os.Stat(ws); err != nil {
		t.Errorf("workspace was removed: %v", err)
	}
	if !strings.Contains(out, "removed "+bin) || !strings.Contains(out, "kept "+ws) {
		t.Errorf("out=%q", out)
	}
}

func TestUninstallRefusesWhatItCannotIdentify(t *testing.T) {
	other := filepath.Join(t.TempDir(), "something-else")
	if err := os.WriteFile(other, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := env(nil)
	e.Executable = func() (string, error) { return other, nil }
	if code, _, errs := run(e, "uninstall"); code != ExitInternal || !strings.Contains(errs, "uninstall:") {
		t.Errorf("code=%d errs=%q", code, errs)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("removed a file that is not infraguard: %v", err)
	}
	if code, _, _ := run(e, "uninstall", "--purge"); code != ExitInvalid {
		t.Errorf("unknown flag accepted: %d", code)
	}
}
