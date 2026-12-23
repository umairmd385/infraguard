//go:build linux

package netguard

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// EnableLoopbackAndBridge brings up the child namespace loopback interface and
// starts an HTTP proxy relay on 127.0.0.1:<ephemeral> forwarding to unixSock.
func EnableLoopbackAndBridge(unixSock string) (addr string, closeFn func(), err error) {
	if err := enableLoopback(); err != nil {
		return "", nil, err
	}
	return startLoopbackBridge(unixSock)
}

func enableLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

func startLoopbackBridge(unixSock string) (string, func(), error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(src net.Conn) {
				defer wg.Done()
				defer func() { _ = src.Close() }()
				stopSrc := context.AfterFunc(ctx, func() { _ = src.Close() })
				defer stopSrc()
				// The proxy hears of a connection only once it speaks: one that
				// only looks whether something listens asked it for nothing.
				first := make([]byte, 1)
				if _, err := io.ReadFull(src, first); err != nil {
					return
				}
				dst, err := net.DialTimeout("unix", unixSock, 5*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = dst.Close() }()
				stopDst := context.AfterFunc(ctx, func() { _ = dst.Close() })
				defer stopDst()
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(dst, io.MultiReader(bytes.NewReader(first), src))
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(src, dst)
					if cw, ok := src.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				<-done
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	}, nil
}
