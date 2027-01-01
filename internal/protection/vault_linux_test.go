//go:build linux

package protection

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVaultRotationRecoveryAndBinding(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := InitializeVault(dir); err != nil {
		t.Fatal(err)
	}
	if InitializeVault(dir) == nil {
		t.Fatal("reinitialized vault")
	}
	first, err := SelectVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(first.Key)
	oldID := KeyID(first.Key)
	sealed, err := SealStored(first.Key, "run", "report.json", []byte("historical"))
	if err != nil {
		t.Fatal(err)
	}
	if err = RotateVault(dir); err != nil {
		t.Fatal(err)
	}
	keys, err := VaultKeys(dir)
	if err != nil || len(keys) != 2 {
		t.Fatal("historical key missing", err)
	}
	defer func() {
		for _, k := range keys {
			clear(k)
		}
	}()
	key, err := SelectStoredKey(sealed, keys...)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := OpenStored(key, "run", "report.json", sealed)
	if err != nil || string(plain) != "historical" {
		t.Fatal("historical open", err)
	}
	clear(plain)
	if _, err = OpenStored(key, "other", "report.json", sealed); err == nil {
		t.Fatal("cross-run substitution")
	}
	if _, err = OpenStored(key, "run", "other.json", sealed); err == nil {
		t.Fatal("cross-file substitution")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err = OpenStored(key, "run", "report.json", sealed); err == nil {
		t.Fatal("accepted tamper")
	}
	if err = RetireVault(dir, oldID); err != nil {
		t.Fatal(err)
	}
	retired, err := VaultKeys(dir)
	if err != nil || len(retired) != 1 {
		t.Fatal("retirement", err)
	}
	for _, k := range retired {
		clear(k)
	}
	if _, err = os.Stat(filepath.Join(dir, "key-"+oldID+".key")); err != nil {
		t.Fatal("retirement deleted material")
	}
	if err = RecoverVault(dir, oldID); err != nil {
		t.Fatal(err)
	}
	state, err := VaultStatus(dir)
	if err != nil || state.Active == oldID || len(state.History) != 1 {
		t.Fatal("recovery changed active key", err)
	}
	if RetireVault(dir, state.Active) == nil {
		t.Fatal("retired active key")
	}
}

func TestVaultRejectsUnsafeFilesAndConcurrentWriter(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := InitializeVault(dir); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if RotateVault(dir) == nil {
		t.Fatal("concurrent rotation accepted")
	}
	if err = unix.Flock(fd, unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	state, err := VaultStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key-"+state.Active+".key")
	if err = os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = SelectVault(dir); err == nil {
		t.Fatal("accepted public key file")
	}
	if err = os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(keyPath, keyPath+".saved"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(keyPath+".saved", keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err = SelectVault(dir); err == nil {
		t.Fatal("accepted symlink")
	}
}
