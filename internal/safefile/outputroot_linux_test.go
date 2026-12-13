//go:build linux

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenOutputRootCreatesPrivateDirectories(t *testing.T) {
	d := tempDir(t)
	f, err := OpenOutputRoot(filepath.Join(d, "a", "b", "reports"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, p := range []string{"a", "a/b", "a/b/reports"} {
		st, err := os.Stat(filepath.Join(d, p))
		if err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", p, st.Mode(), err)
		}
	}
	held, _ := f.Stat()
	named, _ := os.Stat(filepath.Join(d, "a", "b", "reports"))
	if !os.SameFile(held, named) {
		t.Error("returned handle is not the root")
	}
}

func TestOpenOutputRootRefusals(t *testing.T) { // AT-13, AT-14
	d := tempDir(t)
	must(t, os.Symlink(d, filepath.Join(d, "link")))
	shared := mkdir(t, filepath.Join(d, "shared"), 0o777)
	sticky := mkdir(t, filepath.Join(d, "sticky"), 0o777|os.ModeSticky)
	file := write(t, filepath.Join(d, "file"), "x", 0o600)
	for p, want := range map[string]error{
		filepath.Join(d, "link", "r"):  ErrSymlink,
		filepath.Join(d, "link"):       ErrSymlink,
		d + "/x/../r":                  ErrTraversal,
		shared:                         ErrUntrustedDir,
		filepath.Join(shared, "r"):     ErrUntrustedDir,
		sticky:                         ErrUntrustedDir,
		filepath.Join(sticky, "r"):     ErrUntrustedDir,
		file:                           ErrNotDirectory,
		filepath.Join(file, "reports"): ErrNotDirectory,
	} {
		if f, err := OpenOutputRoot(p); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", p, err, want)
			if f != nil {
				f.Close()
			}
		}
	}
	// Nothing may have been created inside a shared directory.
	for _, dir := range []string{shared, sticky} {
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("created something in %s", dir)
		}
	}
}

func TestOpenOutputRootUnderRestrictiveUmask(t *testing.T) {
	d := tempDir(t)
	old := unix.Umask(0o177)
	t.Cleanup(func() { unix.Umask(old) })

	f, err := OpenOutputRoot(filepath.Join(d, "sub", "reports"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, p := range []string{"sub", "sub/reports"} {
		st, err := os.Stat(filepath.Join(d, p))
		if err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode=%v err=%v, want 0700", p, st.Mode().Perm(), err)
		}
	}
}

func TestOpenOutputRootRevalidatesFinalDirPermissions(t *testing.T) {
	d := tempDir(t)
	target := mkdir(t, filepath.Join(d, "reports"), 0o700)
	t.Cleanup(func() { afterDir = func(string) {} })
	afterDir = func(name string) {
		if name == "reports" {
			_ = os.Chmod(target, 0o777)
		}
	}
	if f, err := OpenOutputRoot(target); !errors.Is(err, ErrUntrustedDir) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("err = %v, want ErrUntrustedDir", err)
	}
}
