//go:build linux

package platform

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Error texts are fixed strings: temporary paths are never reported.

func probeOpenat2() error {
	fd, err := unix.Openat2(unix.AT_FDCWD, "/", &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return errors.New("openat2 is not available (Linux 5.6 or later is required)")
	}
	return unix.Close(fd)
}

// scratch runs f in a private temporary directory and removes it.
func scratch(f func(dir string) error) error {
	dir, err := os.MkdirTemp("", "infraguard-probe-")
	if err != nil {
		return errors.New("cannot create a temporary directory")
	}
	defer func() { _ = os.RemoveAll(dir) }()
	return f(dir)
}

func probeRename() error {
	return scratch(func(dir string) error {
		a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
		for _, p := range []string{a, b} {
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				return errors.New("cannot write a temporary file")
			}
		}
		rename := func(from, to string) error {
			return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
		}
		if err := rename(a, b); !errors.Is(err, unix.EEXIST) {
			return errors.New("rename without replace is not enforced")
		}
		if err := rename(a, c); err != nil {
			return errors.New("rename without replace is not available")
		}
		return nil
	})
}

func probeModes() error {
	return scratch(func(dir string) error {
		f, err := os.OpenFile(filepath.Join(dir, "m"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return errors.New("cannot create a temporary file")
		}
		defer f.Close()
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			return errors.New("cannot inspect a temporary file")
		}
		if st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
			return errors.New("file ownership or permissions are not honoured")
		}
		return nil
	})
}
