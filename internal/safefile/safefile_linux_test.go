//go:build linux

package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func write(t *testing.T, path, body string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func tempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	must(t, os.Chmod(d, 0o700))
	return d
}

func TestReadRegularFile(t *testing.T) {
	p := write(t, filepath.Join(tempDir(t), "c.yaml"), "abc", 0o644)
	got, err := Read(p, 3)
	if err != nil || string(got) != "abc" {
		t.Fatalf("Read = %q, %v", got, err)
	}
}

func TestReadSecretRequiresPrivatePermissions(t *testing.T) {
	d := tempDir(t)
	for _, mode := range []os.FileMode{0o600, 0o400, 0o640, 0o604, 0o644} {
		// A new file each time: an unprivileged user cannot rewrite a 0400 one.
		p := write(t, filepath.Join(d, fmt.Sprintf("key-%o", mode)), "secret", mode)
		_, err := ReadSecret(p, 100)
		if mode&0o077 == 0 && err != nil {
			t.Errorf("mode %o: %v", mode, err)
		}
		if mode&0o077 != 0 && !errors.Is(err, ErrSecretPermissions) {
			t.Errorf("mode %o: expected permission error, got %v", mode, err)
		}
	}
}

// A descriptor from OpenDir stays bound to the directory instance it
// verified, not to the path: replacing the path afterward (a classic TOCTOU
// move) must not redirect a later ReadAt through it. Two independent Read
// calls give no such guarantee against each other; this is the property
// Inspect relies on to read a report, a ledger and every evidence file as
// one consistent set rather than three separately-walked snapshots
// (M1E-M03).
func TestOpenDirStaysBoundAfterThePathIsReplaced(t *testing.T) {
	d := tempDir(t)
	write(t, filepath.Join(d, "report.json"), "original", 0o600)

	fd, err := OpenDir(d)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	// Swap the directory at the same path for an entirely different one,
	// after the fd was already opened and verified.
	moved := d + ".orig"
	must(t, os.Rename(d, moved))
	must(t, os.Mkdir(d, 0o700))
	write(t, filepath.Join(d, "report.json"), "replacement", 0o600)

	got, err := ReadAt(fd, "report.json", 100)
	if err != nil || string(got) != "original" {
		t.Fatalf("ReadAt followed the path replacement: got %q, %v, want %q", got, err, "original")
	}
}

func TestReadAtRejectsTraversalAndAbsolutePaths(t *testing.T) {
	parent := tempDir(t)
	write(t, filepath.Join(parent, "secret"), "topsecret", 0o600)
	d := filepath.Join(parent, "sub")
	must(t, os.Mkdir(d, 0o700))

	fd, err := OpenDir(d)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	for _, name := range []string{"../secret", "/etc/passwd", filepath.Join(parent, "secret")} {
		if got, err := ReadAt(fd, name, 100); err == nil {
			t.Errorf("ReadAt(%q) succeeded with %q, want rejection", name, got)
		}
	}
}

func TestReadRejectsUnsafeInputs(t *testing.T) { // AT-14
	d := tempDir(t)
	good := write(t, filepath.Join(d, "good"), "abc", 0o600)

	link := filepath.Join(d, "link")
	must(t, os.Symlink(good, link))
	realDir := filepath.Join(d, "real")
	must(t, os.Mkdir(realDir, 0o700))
	must(t, os.Chmod(realDir, 0o700))
	write(t, filepath.Join(realDir, "f"), "abc", 0o600)
	dirLink := filepath.Join(d, "dirlink")
	must(t, os.Symlink(realDir, dirLink))
	fifo := filepath.Join(d, "fifo")
	must(t, unix.Mkfifo(fifo, 0o600))
	hardSrc := write(t, filepath.Join(d, "hs"), "abc", 0o600)
	hard := filepath.Join(d, "hard")
	must(t, os.Link(hardSrc, hard))

	cases := map[string]struct {
		path string
		want error
	}{
		"final symlink":  {link, ErrSymlink},
		"parent symlink": {filepath.Join(dirLink, "f"), ErrSymlink},
		"fifo":           {fifo, ErrNotRegular},
		"directory":      {realDir, ErrNotRegular},
		"device":         {"/dev/null", ErrNotRegular},
		"hard link":      {hard, ErrHardLink},
		"group writable": {write(t, filepath.Join(d, "g"), "x", 0o620), ErrWritable},
		"world writable": {write(t, filepath.Join(d, "w"), "x", 0o602), ErrWritable},
		"too large":      {write(t, filepath.Join(d, "big"), "abcd", 0o600), ErrTooLarge},
		"missing":        {filepath.Join(d, "none"), ErrNotFound},
	}
	for name, c := range cases {
		if _, err := Read(c.path, 3); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

func TestOwnerMustBeUserOrRoot(t *testing.T) {
	st := unix.Stat_t{Mode: unix.S_IFREG | 0o600, Nlink: 1, Uid: 1234}
	if err := check(&st, 1000); !errors.Is(err, ErrOwner) {
		t.Fatalf("err = %v, want ErrOwner", err)
	}
	for _, uid := range []uint32{0, 1000} {
		st.Uid = uid
		if err := check(&st, 1000); err != nil {
			t.Fatalf("uid %d: %v", uid, err)
		}
	}
}

func TestUnsupportedKernelRefuses(t *testing.T) { // AT-24, no weaker fallback
	p := write(t, filepath.Join(tempDir(t), "c"), "abc", 0o600)
	old := openat2
	t.Cleanup(func() { openat2 = old })
	openat2 = func(int, string, *unix.OpenHow) (int, error) { return -1, unix.ENOSYS }
	if _, err := Read(p, 10); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
}

func TestCheckOutputPath(t *testing.T) {
	d := tempDir(t)
	must(t, os.Symlink(d, filepath.Join(d, "l")))
	if err := CheckOutputPath(filepath.Join(d, "not", "yet", "there")); err != nil {
		t.Fatalf("missing tail: %v", err)
	}
	for _, p := range []string{filepath.Join(d, "l"), filepath.Join(d, "l", "x")} {
		if err := CheckOutputPath(p); !errors.Is(err, ErrSymlink) {
			t.Errorf("%s: err = %v, want ErrSymlink", p, err)
		}
	}
}

func TestWritePrivateFile(t *testing.T) {
	d := tempDir(t)
	must(t, WritePrivateFile(d, "report.html", []byte("<html>ok</html>")))
	got, err := Read(filepath.Join(d, "report.html"), 1024)
	if err != nil || string(got) != "<html>ok</html>" {
		t.Fatalf("read written file: err=%v got=%q", err, got)
	}
	st, err := os.Lstat(filepath.Join(d, "report.html"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file, got mode=%v err=%v", st.Mode(), err)
	}
	if err := WritePrivateFile(d, "report.html", []byte("dup")); !errors.Is(err, ErrOpen) {
		t.Fatalf("expected O_EXCL ErrOpen on existing file, got %v", err)
	}
	for _, bad := range []string{"", ".", "..", "sub/a", "a\x00b"} {
		if err := WritePrivateFile(d, bad, []byte("x")); !errors.Is(err, ErrTraversal) {
			t.Errorf("%q: got %v, want ErrTraversal", bad, err)
		}
	}
	must(t, os.Symlink(d, filepath.Join(d, "sym")))
	if err := WritePrivateFile(filepath.Join(d, "sym"), "x.html", []byte("x")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink dir got %v, want ErrSymlink", err)
	}
}

func TestListSubdirs(t *testing.T) {
	d := tempDir(t)
	if dirs, err := ListSubdirs(d); err != nil || len(dirs) != 0 {
		t.Fatalf("empty dir: got %v err=%v", dirs, err)
	}
	must(t, os.Mkdir(filepath.Join(d, "run1"), 0o700))
	must(t, os.Mkdir(filepath.Join(d, "run2"), 0o700))
	write(t, filepath.Join(d, "file.txt"), "x", 0o600)
	dirs, err := ListSubdirs(d)
	if err != nil || len(dirs) != 2 {
		t.Fatalf("expected 2 subdirs (file filtered out), got %v err=%v", dirs, err)
	}
	must(t, os.Symlink(d, filepath.Join(d, "sym")))
	if _, err := ListSubdirs(filepath.Join(d, "sym")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink dir got %v, want ErrSymlink", err)
	}
	if _, err := ListSubdirs(filepath.Join(d, "missing")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing dir got %v, want ErrNotFound", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
