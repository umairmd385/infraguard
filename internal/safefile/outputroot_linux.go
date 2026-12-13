//go:build linux

package safefile

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// syncDir makes a new entry in the held directory durable.
func syncDir(d *dir) error {
	fd, err := openAt(d.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fsync(fd); err != nil {
		return ErrOpen
	}
	return nil
}

// fixCreatedDirMode restores 0700 on a newly created directory when the
// process umask cleared bits.
func fixCreatedDirMode(parent int, name string, uid uint32) error {
	fd, err := openAt(parent, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return ErrOpen
	}
	if st.Uid != uid && st.Uid != 0 {
		return ErrUntrustedDir
	}
	if err := unix.Fchmod(fd, 0o700); err != nil {
		return ErrOpen
	}
	return nil
}

// OpenOutputRoot returns a handle on the directory at path, verified under
// ADR-0012. Missing directories are created 0700, one verified step at a time,
// and never inside a directory that others can write. Nothing existing is
// changed. The caller applies the stricter rules for the root itself.
func OpenOutputRoot(path string) (*os.File, error) {
	parts, err := components(path)
	if err != nil {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	cur, err := openDir(unix.AT_FDCWD, "/", 0, uid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(cur.fd) }()
	for i, name := range parts {
		next, err := openDir(cur.fd, name, i+1, uid)
		if errors.Is(err, ErrNotFound) {
			if err := cur.verify(uid, false); err != nil {
				return nil, err
			}
			mk := unix.Mkdirat(cur.fd, name, 0o700)
			if mk != nil && !errors.Is(mk, unix.EEXIST) {
				return nil, ErrOpen
			}
			if err := syncDir(cur); err != nil {
				return nil, err
			}
			if mk == nil {
				if err := fixCreatedDirMode(cur.fd, name, uid); err != nil {
					return nil, err
				}
			}
			next, err = openDir(cur.fd, name, i+1, uid)
		}
		if err != nil {
			return nil, err
		}
		_ = unix.Close(cur.fd)
		cur = next
		afterDir(name)
	}
	if err := unix.Fstat(cur.fd, &cur.st); err != nil {
		return nil, ErrOpen
	}
	if err := cur.verify(uid, false); err != nil {
		return nil, err
	}
	fd, err := openAt(cur.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "output-root"), nil
}
