//go:build linux

package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"golang.org/x/sys/unix"
)

func publicationAsset(t *testing.T, name string) findings.DiscoveredAsset {
	t.Helper()
	a, err := NewAsset(name+".example.com", "example.com", "synthetic", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestInventoryPublicationFailures(t *testing.T) {
	for _, stage := range []string{"file-sync", "rename", "directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "out")
			first := publicationAsset(t, "first")
			second := publicationAsset(t, "second")
			if _, _, err := Append(root, []findings.DiscoveredAsset{first}); err != nil {
				t.Fatal(err)
			}
			oldSync, oldRename, oldDir := syncInventoryFile, renameInventory, syncInventoryDir
			defer func() { syncInventoryFile, renameInventory, syncInventoryDir = oldSync, oldRename, oldDir }()
			switch stage {
			case "file-sync":
				syncInventoryFile = func(*os.File) error { return unix.EIO }
			case "rename":
				renameInventory = func(int, string, string) error { return unix.EIO }
			case "directory-sync":
				syncInventoryDir = func(int) error { return unix.EIO }
			}
			_, _, err := Append(root, []findings.DiscoveredAsset{second})
			if err == nil || !errors.Is(err, unix.EIO) {
				t.Fatalf("expected sync or rename failure, got %v", err)
			}
			if errors.Is(err, ErrPublicationUncertain) != (stage == "directory-sync") {
				t.Fatalf("uncertainty: %v", err)
			}
			raw, err := os.ReadFile(filepath.Join(root, fileName))
			if err != nil {
				t.Fatal(err)
			}
			doc, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if stage == "directory-sync" {
				want = 2
			}
			if len(doc.Assets) != want {
				t.Fatalf("published %d assets, want %d", len(doc.Assets), want)
			}
			syncInventoryFile, renameInventory, syncInventoryDir = oldSync, oldRename, oldDir
			retry, _, err := Append(root, []findings.DiscoveredAsset{second, second})
			if err != nil || len(retry.Assets) != 2 {
				t.Fatalf("retry: %+v %v", retry, err)
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if entry.Name() != fileName && entry.Name() != inventoryLockName {
					t.Fatalf("unexpected temporary file %s", entry.Name())
				}
			}
		})
	}
}

func TestConcurrentInventoryAppends(t *testing.T) {
	root := filepath.Join(t.TempDir(), "out")
	const count = 12
	assets := make([]findings.DiscoveredAsset, count)
	for i := range assets {
		assets[i] = publicationAsset(t, string(rune('a'+i)))
	}
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for _, asset := range assets {
		wg.Add(1)
		go func(a findings.DiscoveredAsset) {
			defer wg.Done()
			_, _, err := Append(root, []findings.DiscoveredAsset{a})
			errs <- err
		}(asset)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, fileName))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Parse(raw)
	if err != nil || len(doc.Assets) != count {
		t.Fatalf("lost updates: %d %v", len(doc.Assets), err)
	}
}

func TestInventoryLockRejectsUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(root, "target")
			if err := os.WriteFile(target, []byte("synthetic"), 0600); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(root, inventoryLockName)
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, lock)
			case "hardlink":
				err = os.Link(target, lock)
			case "permissions":
				err = os.WriteFile(lock, nil, 0600)
				if err == nil {
					err = os.Chmod(lock, 0644)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := Append(root, []findings.DiscoveredAsset{publicationAsset(t, "first")}); err == nil {
				t.Fatal("accepted unsafe lock")
			}
			if _, err := os.Stat(filepath.Join(root, fileName)); !os.IsNotExist(err) {
				t.Fatal("published despite unsafe lock")
			}
		})
	}
}

func TestInventoryDoesNotTakeReportDirectoryLock(t *testing.T) {
	root := t.TempDir()
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Append(root, []findings.DiscoveredAsset{publicationAsset(t, "first")}); err != nil {
		t.Fatal(err)
	}
}
