//go:build linux

package protection

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVaultDirectorySyncFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := InitializeVault(dir); err != nil {
		t.Fatal(err)
	}
	old, err := VaultStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	original := syncVaultDir
	defer func() { syncVaultDir = original }()
	calls := 0
	syncVaultDir = func(fd int) error {
		calls++
		if calls == 2 {
			return unix.EIO
		}
		return original(fd)
	}
	err = RotateVault(dir)
	if !errors.Is(err, ErrVaultPublicationUncertain) || !errors.Is(err, ErrVault) {
		t.Fatalf("expected uncertain publication, got %v", err)
	}
	state, err := VaultStatus(dir)
	if err != nil || state.Active == old.Active || len(state.History) != 1 || state.History[0] != old.Active {
		t.Fatalf("published state not recoverable: %+v, %v", state, err)
	}
	keys, err := VaultKeys(dir)
	if err != nil || len(keys) != 2 {
		t.Fatalf("retained keys: %v", err)
	}
	for _, key := range keys {
		clear(key)
	}
}

func TestVaultKeySyncFailureLeavesRecoverableOrphan(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := InitializeVault(dir); err != nil {
		t.Fatal(err)
	}
	old, err := VaultStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	original := syncVaultDir
	syncVaultDir = func(int) error { return unix.EIO }
	defer func() { syncVaultDir = original }()
	if err := RotateVault(dir); !errors.Is(err, ErrVaultPublicationUncertain) {
		t.Fatalf("got %v", err)
	}
	state, err := VaultStatus(dir)
	if err != nil || state.Active != old.Active {
		t.Fatalf("state changed: %+v, %v", state, err)
	}
	inventory, err := InspectVault(dir)
	if err != nil || len(inventory.OrphanIDs) != 1 {
		t.Fatalf("orphan inventory: %+v, %v", inventory, err)
	}
	if err := RecoverVault(dir, inventory.OrphanIDs[0]); !errors.Is(err, ErrVaultPublicationUncertain) {
		t.Fatalf("recovery sync failure: %v", err)
	}
}

func TestVaultReadableDirectoryRemainsBound(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "vault")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fd, unlock, err := lockVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".old"); err != nil {
		unlock()
		t.Fatal(err)
	}
	if err := os.Symlink(parent, dir); err != nil {
		unlock()
		t.Fatal(err)
	}
	if err := publishVaultFile(fd, "test", []byte("synthetic"), false); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("descriptor not closed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir+".old", "test")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(parent, "test")); !os.IsNotExist(err) {
		t.Fatal("followed replacement")
	}
	if _, err := VaultStatus(dir); err == nil {
		t.Fatal("accepted symlink directory")
	}
}
