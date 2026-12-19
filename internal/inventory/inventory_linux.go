//go:build linux

package inventory

import (
	"encoding/json"
	"errors"
	"os"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/safefile"
)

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

	_ = unix.Unlinkat(dirfd, tempName, 0)
	fd, err := unix.Openat2(dirfd, tempName, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    0o600,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
	})
	if err != nil {
		return File{}, false, err
	}
	tmp := os.NewFile(uintptr(fd), tempName)
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		_ = unix.Unlinkat(dirfd, tempName, 0)
		return File{}, false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = unix.Unlinkat(dirfd, tempName, 0)
		return File{}, false, err
	}
	if err := tmp.Close(); err != nil {
		_ = unix.Unlinkat(dirfd, tempName, 0)
		return File{}, false, err
	}
	if err := unix.Renameat2(dirfd, tempName, dirfd, fileName, 0); err != nil {
		_ = unix.Unlinkat(dirfd, tempName, 0)
		return File{}, false, err
	}
	_ = unix.Fsync(dirfd)
	return doc, truncated, nil
}
