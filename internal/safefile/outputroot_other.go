//go:build !linux

package safefile

import "os"

// OpenOutputRoot refuses on unsupported platforms.
func OpenOutputRoot(string) (*os.File, error) { return nil, ErrUnsupported }
