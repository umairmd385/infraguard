//go:build linux

package safefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// openat2 is replaced by tests to simulate kernels without it.
var openat2 = unix.Openat2

func open(path string, flags uint64) (int, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, ErrOpen
	}
	how := &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
	for attempt := 0; ; attempt++ {
		fd, err := openat2(unix.AT_FDCWD, abs, how)
		switch {
		case err == nil:
			return fd, nil
		case (errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN)) && attempt < 8:
			continue
		case errors.Is(err, unix.ENOSYS):
			return -1, ErrUnsupported
		case errors.Is(err, unix.ELOOP):
			return -1, ErrSymlink
		case errors.Is(err, unix.ENOENT):
			return -1, ErrNotFound
		case errors.Is(err, unix.ENXIO):
			return -1, ErrNotRegular
		default:
			return -1, ErrOpen
		}
	}
}

func check(st *unix.Stat_t, uid uint32) error {
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return ErrNotRegular
	case st.Uid != uid && st.Uid != 0:
		return ErrOwner
	case st.Mode&0o022 != 0:
		return ErrWritable
	case st.Nlink != 1:
		return ErrHardLink
	}
	return nil
}

// Read returns the content of a regular, safely owned file of at most max
// bytes. The checks apply to the opened descriptor, not to the path.
func Read(path string, max int64) ([]byte, error) {
	fd, err := open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "input")
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, ErrOpen
	}
	if err := check(&st, uint32(os.Geteuid())); err != nil {
		return nil, err
	}
	if st.Size > max {
		return nil, ErrTooLarge
	}
	// The file may grow after fstat, so the read itself is bounded too.
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, ErrOpen
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

// CheckNoSymlinks verifies that the existing part of path has no symbolic link.
func CheckNoSymlinks(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return ErrOpen
	}
	for {
		fd, err := open(abs, unix.O_PATH)
		if err == nil {
			return unix.Close(fd)
		}
		if !errors.Is(err, ErrNotFound) || abs == filepath.Dir(abs) {
			return err
		}
		abs = filepath.Dir(abs)
	}
}
