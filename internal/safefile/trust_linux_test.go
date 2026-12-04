//go:build linux

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func mkdir(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	must(t, os.Mkdir(path, 0o700))
	must(t, os.Chmod(path, mode))
	return path
}

// B01: nothing may be removed from a path before it is inspected.
func TestParentTraversalIsRefused(t *testing.T) {
	d := tempDir(t)
	x := mkdir(t, filepath.Join(d, "x"), 0o700)
	write(t, filepath.Join(x, "c.yaml"), "lexical", 0o600)
	other := mkdir(t, filepath.Join(d, "other"), 0o700)
	sub := mkdir(t, filepath.Join(other, "sub"), 0o700)
	write(t, filepath.Join(other, "c.yaml"), "kernel", 0o600)
	must(t, os.Symlink(sub, filepath.Join(x, "link")))

	for _, p := range []string{
		x + "/link/../c.yaml", x + "/../x/c.yaml", x + "/..", "..", "../c.yaml", "a/../c.yaml",
	} {
		if _, err := Read(p, 100); !errors.Is(err, ErrTraversal) {
			t.Errorf("Read(%q) = %v, want ErrTraversal", p, err)
		}
		if err := CheckOutputPath(p); !errors.Is(err, ErrTraversal) {
			t.Errorf("CheckOutputPath(%q) = %v, want ErrTraversal", p, err)
		}
	}
}

func TestAcceptedPathForms(t *testing.T) {
	d := tempDir(t)
	c := mkdir(t, filepath.Join(d, "configs"), 0o700)
	write(t, filepath.Join(c, "example.yaml"), "ok", 0o600)
	t.Chdir(d)
	for _, p := range []string{
		"configs/example.yaml", "./configs/./example.yaml", "configs//example.yaml",
		filepath.Join(c, "example.yaml"),
	} {
		if got, err := Read(p, 100); err != nil || string(got) != "ok" {
			t.Errorf("Read(%q) = %q, %v", p, got, err)
		}
	}
	for _, p := range []string{"configs/example.yaml/", "configs/example.yaml/.", ""} {
		if _, err := Read(p, 100); err == nil {
			t.Errorf("Read(%q) accepted", p)
		}
	}
}

// B02: every directory from / must be owned by us or root and not writable by
// others; a sticky bit is enough only above a directory that is itself checked.
func TestDirectoryTrust(t *testing.T) {
	d := tempDir(t)
	cases := map[string]struct {
		outer, inner os.FileMode
		ok           bool
	}{
		"private":               {0o700, 0o700, true},
		"readable by others":    {0o755, 0o755, true},
		"parent group writable": {0o700, 0o770, false},
		"parent world writable": {0o700, 0o707, false},
		"parent sticky shared":  {0o700, 0o777 | os.ModeSticky, false},
		"ancestor group write":  {0o775, 0o700, false},
		"ancestor world write":  {0o777, 0o700, false},
		"ancestor sticky":       {0o777 | os.ModeSticky, 0o700, true},
	}
	i := 0
	for name, c := range cases {
		i++
		outer := filepath.Join(d, string(rune('a'+i)))
		must(t, os.Mkdir(outer, 0o700))
		inner := mkdir(t, filepath.Join(outer, "in"), c.inner)
		p := write(t, filepath.Join(inner, "c"), "x", 0o600)
		must(t, os.Chmod(outer, c.outer))
		_, err := Read(p, 10)
		if c.ok && err != nil || !c.ok && !errors.Is(err, ErrUntrustedDir) {
			t.Errorf("%s: Read err = %v", name, err)
		}
		// Output directory, existing and not yet existing.
		for _, out := range []string{inner, filepath.Join(inner, "new", "reports")} {
			err := CheckOutputPath(out)
			if c.ok && err != nil || !c.ok && !errors.Is(err, ErrUntrustedDir) {
				t.Errorf("%s: CheckOutputPath err = %v", name, err)
			}
		}
	}
}

func TestForeignDirectoryOwnerIsRefused(t *testing.T) {
	st := unix.Stat_t{Mode: unix.S_IFDIR | 0o755, Uid: 1234}
	if err := checkDir(&st, 1000, false); !errors.Is(err, ErrUntrustedDir) {
		t.Fatalf("err = %v", err)
	}
	for _, uid := range []uint32{0, 1000} {
		st.Uid = uid
		if err := checkDir(&st, 1000, true); err != nil {
			t.Fatalf("uid %d: %v", uid, err)
		}
	}
	st = unix.Stat_t{Mode: unix.S_IFDIR | unix.S_ISVTX | 0o777, Uid: 1234}
	if err := checkDir(&st, 1000, false); err == nil {
		t.Fatal("sticky directory owned by another user accepted")
	}
}

func TestOutputPathUnderSymlinkOrFile(t *testing.T) {
	d := tempDir(t)
	must(t, os.Symlink(d, filepath.Join(d, "l")))
	if err := CheckOutputPath(filepath.Join(d, "l", "not", "yet")); !errors.Is(err, ErrSymlink) {
		t.Errorf("under symlink: %v", err)
	}
	f := write(t, filepath.Join(d, "f"), "x", 0o600)
	for _, p := range []string{f, filepath.Join(f, "reports")} {
		if err := CheckOutputPath(p); !errors.Is(err, ErrNotDirectory) {
			t.Errorf("%q: %v", p, err)
		}
	}
}

// Replacing a directory after it was verified must not redirect the read.
func TestReplacementDuringWalkIsNotFollowed(t *testing.T) {
	d := tempDir(t)
	good := mkdir(t, filepath.Join(d, "cfg"), 0o700)
	write(t, filepath.Join(good, "c"), "original", 0o600)
	evil := mkdir(t, filepath.Join(d, "evil"), 0o700)
	write(t, filepath.Join(evil, "c"), "replaced", 0o600)

	t.Cleanup(func() { afterDir = func(string) {} })
	swapped := false
	afterDir = func(name string) {
		if name == "cfg" && !swapped {
			swapped = true
			must(t, os.Rename(good, filepath.Join(d, "moved")))
			must(t, os.Rename(evil, good))
		}
	}
	got, err := Read(filepath.Join(good, "c"), 100)
	if !swapped || err != nil || string(got) != "original" {
		t.Fatalf("swapped=%v got=%q err=%v", swapped, got, err)
	}
}

// Concurrent substitution may change which file is read, never produce a mix.
func TestSubstitutionStress(t *testing.T) {
	d := tempDir(t)
	target := write(t, filepath.Join(d, "c"), "aaaaaaaa", 0o600)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			tmp := filepath.Join(d, "tmp")
			if i%3 == 0 {
				_ = os.Symlink("/etc/hostname", tmp)
			} else {
				_ = os.WriteFile(tmp, []byte("bbbbbbbbbbbbbbbb"), 0o600)
				_ = os.Chmod(tmp, 0o600)
			}
			_ = os.Rename(tmp, target)
		}
	}()
	for i := 0; i < 5000; i++ {
		got, err := Read(target, 100)
		if err == nil && string(got) != "aaaaaaaa" && string(got) != "bbbbbbbbbbbbbbbb" {
			t.Errorf("unexpected content %q", got)
			break
		}
	}
	close(stop)
	wg.Wait()
}

// A relative path is resolved from the kernel's name for the working
// directory, not from $PWD, which may go through a symlink.
func TestRelativePathFromSymlinkedWorkingDirectory(t *testing.T) {
	d := tempDir(t)
	realDir := mkdir(t, filepath.Join(d, "real"), 0o700)
	write(t, filepath.Join(realDir, "c"), "ok", 0o600)
	link := filepath.Join(d, "link")
	must(t, os.Symlink(realDir, link))
	t.Chdir(link)
	if got, err := Read("c", 10); err != nil || string(got) != "ok" {
		t.Fatalf("Read = %q, %v", got, err)
	}
}
