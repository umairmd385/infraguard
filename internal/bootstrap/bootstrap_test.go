//go:build linux

package bootstrap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A write that fails part-way leaves neither files nor the folders made for them.
func TestWriteRemovesWhatItCreatedWhenItFails(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Run("file", func(t *testing.T) {
		root := filepath.Join(base, "ws")
		created, err := write(root, []string{"infra"}, []file{
			{path: "infra/one", data: []byte("x"), mode: 0o600},
			{path: "missing/two", data: []byte("x"), mode: 0o600}, // its folder does not exist
		})
		if err == nil || created != nil {
			t.Fatalf("created=%v err=%v", created, err)
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the workspace was left behind: %v", err)
		}
	})
	t.Run("new parents", func(t *testing.T) {
		top := filepath.Join(base, "a")
		if _, err := write(filepath.Join(top, "b", "ws"), nil, []file{{path: "missing/two", mode: 0o600}}); err == nil {
			t.Fatal("no failure")
		}
		if _, err := os.Lstat(top); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a parent was left behind: %v", err)
		}
	})
	t.Run("unqualified filesystem", func(t *testing.T) {
		shm, err := os.MkdirTemp("/dev/shm", "ig-bootstrap-*")
		if err != nil {
			t.Skip("no tmpfs:", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shm) })
		if _, err := write(filepath.Join(shm, "ws"), []string{"infra"}, nil); !errors.Is(err, ErrHost) {
			t.Fatalf("err=%v", err)
		}
		if ents, err := os.ReadDir(shm); err != nil || len(ents) != 0 {
			t.Errorf("entries=%v err=%v", ents, err)
		}
	})
	t.Run("existing", func(t *testing.T) {
		root := filepath.Join(base, "mine")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := write(root, []string{"infra"}, []file{{path: "missing/two", mode: 0o600}}); err == nil {
			t.Fatal("no failure")
		}
		if ents, err := os.ReadDir(root); err != nil || len(ents) != 0 {
			t.Errorf("entries=%v err=%v", ents, err)
		}
	})
}
