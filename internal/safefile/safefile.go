// Package safefile reads operator input files under the rules of ADR-0007.
// Errors never contain the path.
package safefile

import "errors"

// Errors returned by Read and CheckNoSymlinks.
var (
	ErrUnsupported = errors.New("required filesystem protection is unavailable on this platform")
	ErrNotFound    = errors.New("file not found")
	ErrOpen        = errors.New("file cannot be opened")
	ErrSymlink     = errors.New("path contains a symbolic link")
	ErrNotRegular  = errors.New("not a regular file")
	ErrOwner       = errors.New("file must be owned by the current user or root")
	ErrWritable    = errors.New("file is group or world writable (fix with: chmod go-w FILE)")
	ErrHardLink    = errors.New("file has more than one hard link")
	ErrTooLarge    = errors.New("file exceeds the size limit")
)
