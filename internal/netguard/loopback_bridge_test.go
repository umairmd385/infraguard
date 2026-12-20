//go:build linux

package netguard

import (
	"io"
	"net"
	"path/filepath"
	"testing"
)

func TestStartLoopbackBridgeRelay(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "egress.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unixLn.Close() }()

	go func() {
		for {
			c, aerr := unixLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	addr, closeFn, err := startLoopbackBridge(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()

	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("ping-relay")); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "ping-relay" {
		t.Fatalf("relay mismatch: got=%q err=%v", got, err)
	}
}
