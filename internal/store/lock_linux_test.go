//go:build linux

package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// refused expects Create to fail with want and to leave nothing for runID.
func refused(t *testing.T, root, runID string, want error) {
	t.Helper()
	r, err := Create(context.Background(), root, runID, now)
	if !errors.Is(err, want) || r != nil {
		if r != nil {
			_ = r.Close()
		}
		t.Errorf("got %v, want %v", err, want)
	}
	if _, err := os.Lstat(filepath.Join(root, runID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused run left something behind: %v", err)
	}
}

func TestOneRunPerReportDirectory(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	refused(t, root, id('b'), ErrLocked)
	// held through publication, until Close
	if _, err := r.Publish(report(id('a'))); err != nil {
		t.Fatal(err)
	}
	refused(t, root, id('b'), ErrLocked)
	must(t, r.Close())
	create(t, root, id('b'))
	if got := names(t, root); got != id('a')+" "+id('b') {
		t.Errorf("the directory holds %q: no lock file belongs in it", got)
	}
}

// A cancelled run still owns the directory: it has a report to write.
func TestCancelledRunKeepsTheLockUntilClosed(t *testing.T) {
	root := rootDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Create(ctx, root, id('a'), now)
	must(t, err)
	t.Cleanup(func() { _ = r.Close() })
	cancel()
	refused(t, root, id('b'), ErrLocked)
	_, err = r.Publish(aborted(id('a')))
	must(t, err)
	refused(t, root, id('b'), ErrLocked)
	must(t, r.Close())
	create(t, root, id('b'))
}

func TestDifferentReportDirectoriesAreIndependent(t *testing.T) {
	create(t, rootDir(t), id('a'))
	create(t, rootDir(t), id('a'))
}

func TestOnlyOneOfManyConcurrentRunsGetsTheDirectory(t *testing.T) {
	root := rootDir(t)
	must(t, os.Mkdir(root, 0o700))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var got []*Run
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := Create(context.Background(), root, id("01234567"[i]), now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				got = append(got, r)
			case !errors.Is(err, ErrLocked):
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for _, r := range got {
		_ = r.Close()
	}
	if len(got) != 1 {
		t.Fatalf("%d runs hold the directory", len(got))
	}
}

// A refusal after locking gives the directory back.
func TestFailedCreationReleasesTheLock(t *testing.T) {
	root := rootDir(t)
	first := create(t, root, id('a'))
	must(t, first.Close())
	if _, err := Create(context.Background(), root, id('a'), now); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	create(t, root, id('b'))
}

func TestLockFailureRefusesTheRun(t *testing.T) {
	root := rootDir(t)
	old := flock
	t.Cleanup(func() { flock = old })
	flock = func(int, int) error { return unix.ENOLCK }
	refused(t, root, id('a'), ErrLock)
}

func TestAnUnsafeReportDirectoryIsRefusedBeforeLocking(t *testing.T) {
	root := rootDir(t)
	must(t, os.Mkdir(root, 0o700))
	must(t, os.Symlink(root, root+".link"))
	locked := 0
	old := flock
	t.Cleanup(func() { flock = old })
	flock = func(fd, how int) error { locked++; return old(fd, how) }
	if _, err := Create(context.Background(), root+".link", id('a'), now); err == nil {
		t.Error("a linked directory was accepted")
	}
	must(t, os.Chmod(root, 0o770))
	if _, err := Create(context.Background(), root, id('a'), now); err == nil {
		t.Error("a shared directory was accepted")
	}
	if locked != 0 {
		t.Errorf("locked %d times", locked)
	}
}

// TestLockHolder is the other process of TestAnotherProcessHoldsTheDirectory;
// run on its own it does nothing.
func TestLockHolder(t *testing.T) {
	root := os.Getenv("INFRAGUARD_LOCK_ROOT")
	if root == "" {
		return
	}
	fakeFS(t)
	create(t, root, id('a'))
	fmt.Println("locked")
	_, _ = io.Copy(io.Discard, os.Stdin) // until killed
}

// Real processes: the second is refused while the first lives, and the kernel
// releases the lock of one that is killed, so nothing stale remains.
func TestAnotherProcessHoldsTheDirectory(t *testing.T) {
	root := rootDir(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockHolder$")
	cmd.Env = append(os.Environ(), "INFRAGUARD_LOCK_ROOT="+root)
	in, err := cmd.StdinPipe()
	must(t, err)
	defer func() { _ = in.Close() }()
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "locked\n" {
		t.Fatalf("%q %v", line, err)
	}
	refused(t, root, id('b'), ErrLocked)
	must(t, cmd.Process.Kill())
	_ = cmd.Wait()
	create(t, root, id('b'))
}
