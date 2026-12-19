//go:build linux

package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/safefile"
)

func TestAppendLinuxPersistenceAndSymlinkRefusal(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "out")
	t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	a1, _ := NewAsset("api.example.com", "example.com", "provider:shodan", t0)
	doc, trunc, err := Append(root, []findings.DiscoveredAsset{a1})
	if err != nil || trunc || len(doc.Assets) != 1 {
		t.Fatalf("Append initial failed: doc=%+v trunc=%v err=%v", doc, trunc, err)
	}
	st, err := os.Lstat(filepath.Join(root, "inventory.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("inventory.json mode=%v err=%v, want 0600", st.Mode(), err)
	}

	// Second append with later timestamp preserves earliest first_seen and merges new record.
	a1Later, _ := NewAsset("api.example.com", "example.com", "provider:shodan", t0.Add(time.Hour))
	a2, _ := NewAsset("cdn.example.com", "example.com", "provider:censys", t0.Add(time.Hour))
	doc2, _, err := Append(root, []findings.DiscoveredAsset{a1Later, a2})
	if err != nil || len(doc2.Assets) != 2 || !doc2.Assets[0].FirstSeen.Equal(t0) {
		t.Fatalf("Append merge unexpected: %+v err=%v", doc2, err)
	}

	// Replace inventory.json with symlink -> must refuse cleanly.
	_ = os.Remove(filepath.Join(root, "inventory.json"))
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "inventory.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Append(root, []findings.DiscoveredAsset{a1}); !errors.Is(err, safefile.ErrSymlink) {
		t.Fatalf("symlink inventory.json got %v, want ErrSymlink", err)
	}
}
