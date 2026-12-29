//go:build unix

package cli

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestSnapshotRejectsFIFOWithoutWaitingForWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSnapshot(path); err == nil {
		t.Fatal("FIFO accepted as snapshot")
	}
}
