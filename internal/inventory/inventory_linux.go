//go:build linux

package inventory

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/safefile"
)

const inventoryLockName = ".inventory.lock"

var (
	syncInventoryFile = func(f *os.File) error { return f.Sync() }
	renameInventory   = func(fd int, from, to string) error { return unix.Renameat2(fd, from, fd, to, 0) }
	syncInventoryDir  = unix.Fsync
)

// lockInventory serializes read/merge/replace without taking the report
// store's lock on the output directory. The lock file is never removed.
func lockInventory(dirfd int) (int, error) {
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Openat(dirfd, inventoryLockName, flags|unix.O_CREAT|unix.O_EXCL, 0600)
	if errors.Is(err, unix.EEXIST) {
		fd, err = unix.Openat(dirfd, inventoryLockName, flags, 0)
	} else if err == nil {
		if err = unix.Fchmod(fd, 0600); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	}
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) ||
		st.Mode&0777 != 0600 || st.Nlink != 1 {
		_ = unix.Close(fd)
		return -1, ErrInvalid
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// Append reads any existing inventory.json under the trusted output root,
// merges newly discovered assets without mutating earlier first_seen stamps,
// and atomically replaces inventory.json using openat2 + renameat2.
func Append(root string, incoming []findings.DiscoveredAsset) (File, bool, error) {
	dirFile, err := safefile.OpenOutputRoot(root)
	if err != nil {
		return File{}, false, err
	}
	defer func() { _ = dirFile.Close() }()
	dirfd := int(dirFile.Fd())
	lockfd, err := lockInventory(dirfd)
	if err != nil {
		return File{}, false, err
	}
	defer func() { _ = unix.Close(lockfd) }()

	var existing []findings.DiscoveredAsset
	raw, err := safefile.ReadAt(dirfd, fileName, maxFileBytes)
	switch {
	case err == nil:
		parsed, perr := Parse(raw)
		if perr != nil {
			return File{}, false, perr
		}
		existing = parsed.Assets
	case errors.Is(err, safefile.ErrNotFound):
	default:
		return File{}, false, err
	}

	merged, truncated, err := Merge(existing, incoming)
	if err != nil {
		return File{}, false, err
	}
	doc := File{Schema: 1, Assets: merged}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return File{}, false, err
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxFileBytes {
		return File{}, false, ErrInvalid
	}

	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return File{}, false, err
	}
	tempName := ".inventory-" + hex.EncodeToString(random[:]) + ".tmp"
	fd, err := unix.Openat2(dirfd, tempName, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    0o600,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
	})
	if err != nil {
		return File{}, false, err
	}
	pending := true
	defer func() {
		if pending {
			_ = unix.Unlinkat(dirfd, tempName, 0)
		}
	}()
	tmp := os.NewFile(uintptr(fd), tempName)
	n, err := tmp.Write(encoded)
	if err == nil && n != len(encoded) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = syncInventoryFile(tmp)
	}
	closeErr := tmp.Close()
	if err != nil {
		return File{}, false, err
	}
	if closeErr != nil {
		return File{}, false, closeErr
	}
	if err := renameInventory(dirfd, tempName, fileName); err != nil {
		return File{}, false, err
	}
	pending = false
	if err := syncInventoryDir(dirfd); err != nil {
		// The new name is visible. Keep it for inspection and a deduplicated retry.
		return File{}, false, errors.Join(ErrPublicationUncertain, err)
	}
	return doc, truncated, nil
}
