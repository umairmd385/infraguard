//go:build linux

package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	// openat2 is replaced by tests to simulate kernels without it.
	openat2 = unix.Openat2
	// afterDir is called by the walk once a directory is verified and held, so
	// that tests can replace it at the worst moment.
	afterDir = func(string) {}
)

// openAt opens one path component relative to a held directory.
func openAt(dirfd int, name string, flags uint64) (int, error) {
	resolve := uint64(unix.RESOLVE_NO_SYMLINKS)
	if dirfd != unix.AT_FDCWD {
		resolve |= unix.RESOLVE_BENEATH
	}
	how := &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: resolve}
	for attempt := 0; ; attempt++ {
		fd, err := openat2(dirfd, name, how)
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
		case errors.Is(err, unix.ENOTDIR):
			return -1, ErrNotDirectory
		case errors.Is(err, unix.ENXIO):
			return -1, ErrNotRegular
		default:
			return -1, ErrOpen
		}
	}
}

// checkDir applies ADR-0012 to one directory. stickyOK is true only when a
// further entry below it will itself be verified: in a sticky directory others
// cannot rename or remove an entry they do not own.
func checkDir(st *unix.Stat_t, uid uint32, stickyOK bool) error {
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return ErrNotDirectory
	case st.Uid != uid && st.Uid != 0:
		return ErrUntrustedDir
	case st.Mode&0o022 != 0 && !(stickyOK && st.Mode&unix.S_ISVTX != 0):
		return ErrUntrustedDir
	}
	return nil
}

// dir is a held, verified directory.
type dir struct {
	fd    int
	level int // components below "/"
	st    unix.Stat_t
}

func (d *dir) verify(uid uint32, stickyOK bool) error {
	if err := checkDir(&d.st, uid, stickyOK); err != nil {
		return fmt.Errorf("%w (level %d below /)", err, d.level)
	}
	return nil
}

func openDir(parent int, name string, level int, uid uint32) (*dir, error) {
	fd, err := openAt(parent, name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	d := &dir{fd: fd, level: level}
	if err := unix.Fstat(fd, &d.st); err != nil {
		_ = unix.Close(fd)
		return nil, ErrOpen
	}
	if err := d.verify(uid, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return d, nil
}

// walk opens "/" and then each name relative to the previous descriptor, so a
// path replaced after verification is not followed. It returns the deepest
// directory reached; with allowMissing it stops at the first absent name.
func walk(names []string, uid uint32, allowMissing bool) (*dir, error) {
	cur, err := openDir(unix.AT_FDCWD, "/", 0, uid)
	if err != nil {
		return nil, err
	}
	for i, name := range names {
		next, err := openDir(cur.fd, name, i+1, uid)
		if allowMissing && errors.Is(err, ErrNotFound) {
			break
		}
		_ = unix.Close(cur.fd)
		if err != nil {
			return nil, err
		}
		cur = next
		afterDir(name)
	}
	return cur, nil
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
// bytes in a trusted directory chain. The file checks apply to the descriptor
// that is read.
func Read(path string, max int64) ([]byte, error) {
	return read(path, max, false)
}

// ReadSecret additionally requires a file owned by the current user with no
// group or other permissions. Use it for private signing keys.
func ReadSecret(path string, max int64) ([]byte, error) {
	return read(path, max, true)
}

func read(path string, max int64, secret bool) ([]byte, error) {
	parts, err := components(path)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 || strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.") {
		return nil, ErrNotRegular
	}
	uid := uint32(os.Geteuid())
	parent, err := walk(parts[:len(parts)-1], uid, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parent.fd) }()
	// The directory holding the file may not be shared, sticky or not.
	if err := parent.verify(uid, false); err != nil {
		return nil, err
	}
	return readAt(parent.fd, parts[len(parts)-1], max, secret)
}

// OpenDir walks and verifies path the same way Read does, and returns the
// held directory descriptor instead of closing it. A caller that needs
// several files out of the same directory (M1E-M03: Inspect reading a
// report, an audit ledger and every evidence file) should hold one fd via
// OpenDir and read each file with ReadAt against it, rather than calling
// Read per file: each Read independently re-walks and re-verifies from "/",
// so two Read calls for "the same" directory give no guarantee they saw the
// same directory instance if it was replaced between them. One OpenDir
// plus repeated ReadAt calls does. The caller must close the returned fd.
func OpenDir(path string) (int, error) {
	parts, err := components(path)
	if err != nil {
		return -1, err
	}
	uid := uint32(os.Geteuid())
	d, err := walk(parts, uid, false)
	if err != nil {
		return -1, err
	}
	if err := d.verify(uid, false); err != nil {
		_ = unix.Close(d.fd)
		return -1, err
	}
	return d.fd, nil
}

// ReadAt is Read's per-file logic, applied to a file by name relative to an
// already-held, already-verified directory descriptor (from OpenDir),
// instead of walking a path from "/" again.
func ReadAt(dirfd int, name string, max int64) ([]byte, error) {
	return readAt(dirfd, name, max, false)
}

// ReadSecretAt reads a private file relative to a held, verified directory.
func ReadSecretAt(dirfd int, name string, max int64) ([]byte, error) {
	return readAt(dirfd, name, max, true)
}

func readAt(dirfd int, name string, max int64, secret bool) ([]byte, error) {
	uid := uint32(os.Geteuid())
	fd, err := openAt(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "input")
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, ErrOpen
	}
	if err := check(&st, uid); err != nil {
		return nil, err
	}
	if secret && (st.Uid != uid || st.Mode&0o077 != 0) {
		return nil, ErrSecretPermissions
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

// CheckOutputPath verifies the existing part of a directory path. It is a
// point-in-time check; holding the descriptor for writing is M1-E work.
func CheckOutputPath(path string) error {
	parts, err := components(path)
	if err != nil {
		return err
	}
	uid := uint32(os.Geteuid())
	last, err := walk(parts, uid, true)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(last.fd) }()
	// Reports, or the missing directories for them, will be created here.
	return last.verify(uid, false)
}

// WritePrivateFile writes data to a new regular file name inside dirPath (0600,
// refusing symlinks, traversal, or pre-existing entries).
func WritePrivateFile(dirPath, name string, data []byte) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || strings.ContainsRune(name, 0) {
		return ErrTraversal
	}
	dirfd, err := OpenDir(dirPath)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirfd) }()
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return ErrOpen
	}
	f := os.NewFile(uintptr(fd), name)
	for written := 0; written < len(data); {
		n, werr := f.Write(data[written:])
		written += n
		if werr != nil {
			_ = f.Close()
			_ = unix.Unlinkat(dirfd, name, 0)
			return ErrOpen
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = unix.Unlinkat(dirfd, name, 0)
		return ErrOpen
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlinkat(dirfd, name, 0)
		return ErrOpen
	}
	return nil
}

// ListSubdirs opens dirPath without following symlinks and returns the names of
// direct subdirectories inside it.
func ListSubdirs(dirPath string) ([]string, error) {
	pathfd, err := OpenDir(dirPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(pathfd) }()
	rdFD, err := openAt(pathfd, ".", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(rdFD), "dir")
	entries, err := f.ReadDir(0)
	_ = f.Close()
	if err != nil {
		return nil, ErrOpen
	}
	var names []string
	for _, ent := range entries {
		if ent.IsDir() {
			names = append(names, ent.Name())
		}
	}
	return names, nil
}
