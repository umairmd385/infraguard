//go:build linux

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/output"
)

func TestProtectCreatesPrivateNonOverwritingExports(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The default umask can leave it group writable, which key reading refuses.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, "keys")
	exports := filepath.Join(dir, "exports")
	for _, p := range []string{keys, exports} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(keys, "key")
	input := filepath.Join(dir, "input")
	if err := os.WriteFile(key, []byte(strings.Repeat("01", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, []byte("sensitive"), 0o600); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(exports, "sealed")
	var diag bytes.Buffer
	f := protectFlags{mode: "seal", kind: "snapshot", in: input, out: sealed, key: key}
	if code := runProtect(f, output.New(&diag)); code != ExitOK {
		t.Fatalf("seal %d %s", code, diag.String())
	}
	st, err := os.Stat(sealed)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	if code := runProtect(f, output.New(&diag)); code == ExitOK {
		t.Fatal("overwrote output")
	}
	f.mode = "open"
	f.in = sealed
	f.out = filepath.Join(exports, "restored")
	if code := runProtect(f, output.New(&diag)); code != ExitOK {
		t.Fatalf("open %d %s", code, diag.String())
	}
	raw, err := os.ReadFile(f.out)
	if err != nil || string(raw) != "sensitive" {
		t.Fatal("bad recovery")
	}
	f.out = filepath.Join(keys, "unsafe")
	if code := runProtect(f, output.New(&diag)); code == ExitOK {
		t.Fatal("allowed key beside output")
	}
	redactedInput := filepath.Join(dir, "document.json")
	if err := os.WriteFile(redactedInput, []byte(`{"password":"secret","name":"private"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	redacted := protectFlags{mode: "redact", kind: "snapshot", in: redactedInput, out: filepath.Join(exports, "redacted"), fields: []string{"/name"}}
	if code := runProtect(redacted, output.New(&diag)); code != ExitOK {
		t.Fatalf("redact %d %s", code, diag.String())
	}
	raw, err = os.ReadFile(redacted.out)
	if err != nil || bytes.Contains(raw, []byte(`"secret"`)) || bytes.Contains(raw, []byte(`"private"`)) {
		t.Fatal("redacted output contains protected values")
	}
	if code := runProtect(redacted, output.New(&diag)); code == ExitOK {
		t.Fatal("overwrote redacted output")
	}
}
