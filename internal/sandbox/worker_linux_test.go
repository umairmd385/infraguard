//go:build linux

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func init() {
	RegisterWorker("test-hostile", hostileWorker)
	RegisterWorker("test-hang", func(io.ReadWriter) error { time.Sleep(time.Hour); return nil })
}

// hostileWorker tries each way out and reports, per attempt, whether it worked.
func hostileWorker(ch io.ReadWriter) error {
	var ports struct{ TCP int }
	if err := json.NewDecoder(ch).Decode(&ports); err != nil {
		return err
	}
	escaped := map[string]bool{}
	dial := func(name, network, address string) {
		c, err := net.DialTimeout(network, address, time.Second)
		if err == nil {
			_ = c.Close()
		}
		escaped[name] = err == nil
	}
	dial("host loopback", "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(ports.TCP)))
	dial("ipv6 loopback", "tcp6", "[::1]:53")
	dial("ipv4 remote", "tcp4", "192.0.2.1:443")
	dial("ipv6 remote", "tcp6", "[2001:db8::1]:443")
	dial("dns udp", "udp", "192.0.2.53:53")
	_, err := net.LookupHost("example.invalid")
	escaped["dns lookup"] = err == nil
	for name, family := range map[string]int{"inet socket": unix.AF_INET, "inet6 socket": unix.AF_INET6,
		"unix socket": unix.AF_UNIX, "netlink socket": unix.AF_NETLINK, "packet socket": unix.AF_PACKET} {
		fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		escaped[name] = err == nil
	}
	_, err = os.ReadFile("/etc/passwd")
	escaped["host file"] = err == nil
	_, err = os.Stat("/proc/1")
	escaped["proc"] = err == nil
	escaped["write root"] = os.WriteFile("/x", nil, 0o600) == nil
	escaped["exec"] = exec.Command("/bin/target").Start() == nil
	escaped["execve"] = !errors.Is(syscall.Exec("/bin/target", []string{"x"}, nil), unix.EPERM)
	escaped["new namespace"] = unix.Unshare(unix.CLONE_NEWUSER) == nil
	escaped["mount"] = unix.Mount("tmpfs", "/scratch", "tmpfs", 0, "") == nil
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GODEBUG=") {
			escaped["environment "+kv] = true
		}
	}
	// Nothing but the channel should be a socket, and no descriptor a host file.
	var sockets int
	for fd := 0; fd < 256; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			continue
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFSOCK:
			sockets++
		case unix.S_IFDIR:
			escaped["directory descriptor "+strconv.Itoa(fd)] = true
		}
	}
	escaped["extra socket"] = sockets != 1
	return json.NewEncoder(ch).Encode(escaped)
}

func requireWorker(t *testing.T, ctx context.Context, name string) *Worker {
	t.Helper()
	w, err := StartWorker(ctx, name, Limits{})
	if err != nil {
		if os.Getenv("INFRAGUARD_QUALIFY") == "" && (os.Getuid() == 0 || strings.Contains(err.Error(), "operation not permitted")) {
			t.Skipf("isolation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	return w
}

func TestWorkerCannotLeaveItsChannel(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "synthetic")
	// An inheritable host descriptor, as a careless parent might leave.
	fd, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	w := requireWorker(t, ctx, "test-hostile")
	defer w.Kill()
	port := l.Addr().(*net.TCPAddr).Port
	if err := json.NewEncoder(w).Encode(map[string]int{"TCP": port}); err != nil {
		t.Fatal(err)
	}
	var escaped map[string]bool
	if err := json.NewDecoder(bufio.NewReader(w)).Decode(&escaped); err != nil {
		t.Fatalf("%v; stderr: %s", err, w.stderr.Bytes())
	}
	if len(escaped) < 19 {
		t.Fatalf("only %d attempts reported", len(escaped))
	}
	for attempt, worked := range escaped {
		if worked {
			t.Errorf("escaped: %s", attempt)
		}
	}
	if err := w.Wait(); err != nil {
		t.Fatalf("%v; %s", err, w.stderr.Bytes())
	}
}

func TestWorkerDiesWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wctx, stop := context.WithCancel(ctx)
	w := requireWorker(t, wctx, "test-hang")
	pid := w.proc.Pid
	stop()
	if w.Wait() == nil {
		t.Fatal("a killed worker reported success")
	}
	if err := unix.Kill(pid, 0); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("worker %d still exists: %v", pid, err)
	}
}

func TestUnknownWorkerIsRefused(t *testing.T) {
	if _, err := StartWorker(context.Background(), "absent", Limits{}); !errors.Is(err, ErrIsolation) {
		t.Fatalf("err=%v", err)
	}
}
