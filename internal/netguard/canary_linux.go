package netguard

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// The sandbox canary (M3-S) needs a listener the sandbox must not reach, and a
// way to try. Both stay on 127.0.0.1.

// CanaryListener listens on the loopback of the calling network namespace.
func CanaryListener() (port int, closeFn func(), err error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, nil, err
	}
	closeFn = func() { _ = unix.Close(fd) }
	err = unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	if err == nil {
		err = unix.Listen(fd, 4)
	}
	var sa unix.Sockaddr
	if err == nil {
		sa, err = unix.Getsockname(fd)
	}
	in4, ok := sa.(*unix.SockaddrInet4)
	if err != nil || !ok {
		closeFn()
		return 0, nil, fmt.Errorf("canary listener: %v", err)
	}
	return in4.Port, closeFn, nil
}

// CanaryReaches reports whether a connection to that port succeeds from here.
func CanaryReaches(port int) bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false // no socket, no connection
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}) == nil
}
