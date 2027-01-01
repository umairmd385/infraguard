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

func TestReleaseArtifactIdentityAndHistoricalKeys(t *testing.T) {
	oldPublic, oldPrivate, err := supplychain.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	newPublic, _, err := supplychain.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"infraguard", "SHA256SUMS", "infraguard.cdx.json", "build-provenance.json"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			sig := path + ".sig.json"
			body := []byte("synthetic candidate aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("INFRAGUARD_RELEASE_SIGNING_KEY", oldPrivate)
			t.Setenv("INFRAGUARD_RELEASE_PUBLIC_KEY", oldPublic)
			if err := run([]string{"sign", path, sig}); err != nil {
				t.Fatal(err)
			}
			t.Setenv("INFRAGUARD_RELEASE_PUBLIC_KEY", newPublic)
			if run([]string{"verify", path, sig}) == nil {
				t.Fatal("new key accepted historical signature")
			}
			t.Setenv("INFRAGUARD_RELEASE_PUBLIC_KEY", oldPublic)
			if err := run([]string{"verify", path, sig}); err != nil {
				t.Fatal(err)
			}
			renamed := path + ".renamed"
			if err := os.WriteFile(renamed, body, 0o600); err != nil {
				t.Fatal(err)
			}
			if run([]string{"verify", renamed, sig}) == nil {
				t.Fatal("renamed artifact accepted")
			}
			if err := os.WriteFile(path, []byte("synthetic candidate bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), 0o600); err != nil {
				t.Fatal(err)
			}
			if run([]string{"verify", path, sig}) == nil {
				t.Fatal("modified artifact or candidate metadata accepted")
			}
		})
	}
}
