package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/umairmd385/infraguard/internal/supplychain"
)

func TestReleaseSigningRequiresPinnedKey(t *testing.T) {
	pub, priv, err := supplychain.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := supplychain.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	artifact := filepath.Join(dir, "artifact")
	sig := artifact + ".sig.json"
	if err := os.WriteFile(artifact, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRAGUARD_RELEASE_SIGNING_KEY", priv)
	t.Setenv("INFRAGUARD_RELEASE_PUBLIC_KEY", other)
	if err := run([]string{"sign", artifact, sig}); err == nil {
		t.Fatal("signed with wrong publisher key")
	}
	t.Setenv("INFRAGUARD_RELEASE_PUBLIC_KEY", pub)
	if err := run([]string{"sign", artifact, sig}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"sign", artifact, sig}); err == nil {
		t.Fatal("overwrote signature")
	}
	if err := run([]string{"verify", artifact, sig}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRAGUARD_RELEASE_PUBLIC_KEY", other)
	if err := run([]string{"verify", artifact, sig}); err == nil {
		t.Fatal("verified with wrong key")
	}
	t.Setenv("INFRAGUARD_RELEASE_PUBLIC_KEY", pub)
	if err := os.WriteFile(artifact, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", artifact, sig}); err == nil {
		t.Fatal("verified tampered artifact")
	}
}
