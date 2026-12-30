//go:build linux && amd64

package sandbox

import "golang.org/x/sys/unix"

// Syscalls the worker filter refuses that not every architecture numbers.
func init() { archSyscalls = []uint32{unix.SYS_FORK, unix.SYS_VFORK, unix.SYS_ACCEPT} }
