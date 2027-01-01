package cli

import (
	"bytes"
	"testing"

	"github.com/umairmd385/infraguard/internal/protection"
)

func TestUnifiedFlagsRequireExplicitAuthorizationAndSealing(t *testing.T) {
	for _, args := range [][]string{
		{"--live-plan", "plan.json"},
		{"--live-plan", "plan.json", "--allow-live", "--out", "out.enc"},
		{"--live-plan", "plan.json", "--allow-live", "--out", "out.enc", "--seal-vault", "vault", "--format", "html"},
		{"--manifest", "local.json", "--out", "out.enc"},
	} {
		if _, ok := parseOffline(args); ok {
			t.Fatal("accepted unsafe flags")
		}
	}
	if _, ok := parseOffline([]string{"--live-plan", "plan.json", "--allow-live", "--out", "out.enc", "--seal-vault", "vault"}); !ok {
		t.Fatal("rejected explicit guarded plan")
	}
	if _, ok := planRelative("/private/base", "../other"); ok {
		t.Fatal("accepted traversal")
	}
	if _, ok := planRelative("/private/base", "/other"); ok {
		t.Fatal("accepted absolute path")
	}
}

func TestVaultAndKeySelectorsAreExclusive(t *testing.T) {
	args, v, ok := extractDecryptVault([]string{"history", "--dir", "reports", "--decrypt-vault", "vault"})
	if !ok || v != "vault" {
		t.Fatal("vault flag")
	}
	_, k, ok := extractDecryptKey(args)
	if !ok || k != "" {
		t.Fatal("unexpected key")
	}
	if _, _, ok = extractDecryptVault([]string{"history", "--decrypt-vault", "a", "--decrypt-vault", "b"}); ok {
		t.Fatal("duplicate vault")
	}
}

func TestHistoryRequiresSealedPublication(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	sealed, err := protection.SealStored(key, "run", "report.json", []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if !sealedHistory(sealed, key) || sealedHistory([]byte("{}"), key) ||
		sealedHistory(sealed, bytes.Repeat([]byte{2}, 32)) {
		t.Fatal("accepted plaintext or an unknown key")
	}
}

func TestVaultRefusesUnsupportedPlatform(t *testing.T) {
	e := env(nil)
	e.System.GOOS = "darwin"
	if code, _, _ := run(e, "vault", "status", "--dir", "unused"); code != ExitUnmet {
		t.Fatalf("unsupported vault platform: got %d, want %d", code, ExitUnmet)
	}
}
