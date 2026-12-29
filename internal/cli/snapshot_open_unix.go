//go:build unix

package cli

import (
	"os"
	"syscall"
)

// Opening nonblocking prevents a substituted FIFO from hanging the CLI.
// readSnapshot checks the opened descriptor before reading.
func openSnapshot(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
