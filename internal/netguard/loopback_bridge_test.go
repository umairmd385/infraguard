//go:build linux

package netguard

import (
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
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

// A scanner may only look whether its proxy listens (Nuclei does). A connection
// that sent nothing asked for nothing, and the proxy, which counts one as a
// request it refused, never sees it.
func TestLoopbackBridgeDropsASilentConnection(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "egress.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unixLn.Close() }()
	var accepted atomic.Int32
	go func() {
		for {
			c, aerr := unixLn.Accept()
			if aerr != nil {
				return
			}
			accepted.Add(1)
			go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, c) }()
		}
	}()
	addr, closeFn, err := startLoopbackBridge(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = probe.Close()

	// One that speaks is relayed whole, its first byte included.
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Write([]byte("yz")); err != nil {
		t.Fatal(err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "xyz" {
		t.Fatalf("relay: %q %v", got, err)
	}
	closeFn()
	if n := accepted.Load(); n != 1 {
		t.Fatalf("the proxy saw %d connections, want 1", n)
	}
}
