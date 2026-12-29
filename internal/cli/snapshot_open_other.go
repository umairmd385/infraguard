//go:build !unix

package cli

import "os"

func openSnapshot(path string) (*os.File, error) { return os.Open(path) }
