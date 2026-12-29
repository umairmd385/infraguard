// Package safefile reads operator input files under the rules of ADR-0007 and
// ADR-0012. Errors never contain the path.
//
// Operator paths must not be passed through filepath.Abs, Clean, Join or Dir:
// those remove components before they can be inspected.
package safefile

import (
	"errors"
	"strings"
	"syscall"
)

// Errors returned by this package.
var (
	ErrUnsupported       = errors.New("required filesystem protection is unavailable on this platform")
	ErrNotFound          = errors.New("file not found")
	ErrOpen              = errors.New("file cannot be opened")
	ErrTraversal         = errors.New("path must not contain '..'")
	ErrSymlink           = errors.New("path contains a symbolic link")
	ErrNotRegular        = errors.New("not a regular file")
	ErrNotDirectory      = errors.New("a path component is not a directory")
	ErrUntrustedDir      = errors.New("a directory in the path is writable by other users or has another owner")
	ErrOwner             = errors.New("file must be owned by the current user or root")
	ErrWritable          = errors.New("file is group or world writable (fix with: chmod go-w FILE)")
	ErrHardLink          = errors.New("file has more than one hard link")
	ErrTooLarge          = errors.New("file exceeds the size limit")
	ErrSecretPermissions = errors.New("secret file must be owned by the current user and inaccessible to group and other users")
)

// components returns the parts of the absolute form of path. Only empty and
// "." parts are dropped; ".." is refused rather than interpreted.
func components(path string) ([]string, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, ErrOpen
	}
	for _, p := range strings.Split(path, "/") {
		if p == ".." {
			return nil, ErrTraversal
		}
	}
	if path[0] != '/' {
		// The kernel's name for the working directory, not $PWD.
		wd, err := syscall.Getwd()
		if err != nil || !strings.HasPrefix(wd, "/") {
			return nil, ErrOpen
		}
		path = wd + "/" + path
	}
	var parts []string
	for _, p := range strings.Split(path, "/") {
		if p != "" && p != "." {
			parts = append(parts, p)
		}
	}
	return parts, nil
}

// Absolute returns the absolute form of path under the path contract.
func Absolute(path string) (string, error) {
	parts, err := components(path)
	if err != nil {
		return "", err
	}
	return "/" + strings.Join(parts, "/"), nil
}
