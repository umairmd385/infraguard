//go:build linux

package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if handled, code := EnterInit(os.Args); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

const hostileProbeSource = `package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// tryWrite attempts every route to a writable read-only input and exits
// non-zero if any of them lands a write in dir.
func tryWrite(dir string) {
	bad := func(route string) {
		f := dir + "/pwn-" + route
		if err := os.WriteFile(f, []byte("no"), 0o600); err == nil {
			fmt.Fprintf(os.Stderr, "wrote %s after %s\n", f, route)
			os.Exit(41)
		}
	}
	bad("direct")
	if err := syscall.Mount("", dir, "", syscall.MS_REMOUNT|syscall.MS_BIND, ""); err == nil {
		bad("remount")
		fmt.Fprintln(os.Stderr, "remount rw was permitted")
		os.Exit(42)
	}
	// mount_setattr(AT_FDCWD, dir, 0, {attr_clr: MOUNT_ATTR_RDONLY}, 32)
	attr := [4]uint64{0, 1, 0, 0}
	p, _ := syscall.BytePtrFromString(dir)
	at := -100
	if _, _, e := syscall.Syscall6(442, uintptr(at), uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&attr)), 32, 0); e == 0 {
		bad("mount_setattr")
		fmt.Fprintln(os.Stderr, "mount_setattr was permitted")
		os.Exit(43)
	}
	if err := syscall.Mount("tmpfs", "/scratch", "tmpfs", 0, ""); err == nil {
		fmt.Fprintln(os.Stderr, "new mount was permitted")
		os.Exit(44)
	}
	if err := syscall.Unmount(dir, syscall.MNT_DETACH); err == nil {
		fmt.Fprintln(os.Stderr, "umount was permitted")
		os.Exit(45)
	}
}

func checkNoCaps() {
	hdr := struct {
		version uint32
		pid     int32
	}{0x20080522, 0}
	var data [6]uint32
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)), 0); e != 0 || data != [6]uint32{} {
		fmt.Fprintf(os.Stderr, "capabilities remain: %x errno=%v\n", data, e)
		os.Exit(46)
	}
	for c := uintptr(0); c < 64; c++ {
		v, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, 23, c, 0) // PR_CAPBSET_READ
		if e != 0 {
			break
		}
		amb, _, _ := syscall.RawSyscall6(syscall.SYS_PRCTL, 47, 1, c, 0, 0, 0) // PR_CAP_AMBIENT_IS_SET
		if v != 0 || amb != 0 {
			fmt.Fprintf(os.Stderr, "cap %d bounding=%d ambient=%d\n", c, v, amb)
			os.Exit(47)
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "proxyarg": // the proxy named on the command line is the one of the environment
		if len(os.Args) != 4 || os.Args[2] != os.Getenv("HTTP_PROXY") || os.Args[3] != "x@PROXY@" ||
			!strings.HasPrefix(os.Args[2], "http://127.0.0.1:") {
			fmt.Fprintln(os.Stderr, "args:", os.Args, os.Getenv("HTTP_PROXY"))
			os.Exit(60)
		}
		fmt.Println("proxyarg-ok")

	case "env":
		for _, kv := range os.Environ() {
			if strings.Contains(kv, "HOST_SECRET") {
				fmt.Fprintln(os.Stderr, "leaked secret:", kv)
				os.Exit(10)
			}
		}
		if os.Getenv("HOME") != "/scratch" || os.Getenv("TMPDIR") != "/scratch" || os.Getenv("LC_ALL") != "C" {
			fmt.Fprintln(os.Stderr, "unexpected env:", os.Environ())
			os.Exit(11)
		}
		b, err := io.ReadAll(os.Stdin)
		if err != nil || len(b) != 0 {
			fmt.Fprintln(os.Stderr, "stdin not empty:", len(b), err)
			os.Exit(12)
		}
		fmt.Println("env-ok")

	case "fds":
		for fd := 3; fd < 64; fd++ {
			_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
			if errno == 0 {
				fmt.Fprintf(os.Stderr, "fd %d unexpectedly open\n", fd)
				os.Exit(13)
			}
		}
		fmt.Println("fds-ok")

	case "net":
		for _, target := range []struct {
			netw string
			addr string
		}{
			{"tcp4", "192.0.2.1:80"},
			{"udp4", "192.0.2.1:53"},
			{"tcp6", "[2001:db8::1]:80"},
			{"ip4:icmp", "192.0.2.1"},
			{"unix", "/tmp/ig-host.sock"},
			{"unix", "@ig-host-abstract"},
		} {
			c, err := net.DialTimeout(target.netw, target.addr, 150*time.Millisecond)
			if err == nil {
				_ = c.Close()
				fmt.Fprintf(os.Stderr, "unexpected network success: %s %s\n", target.netw, target.addr)
				os.Exit(14)
			}
		}
		ifaces, err := net.Interfaces()
		if err == nil {
			for _, ifc := range ifaces {
				if ifc.Flags&net.FlagLoopback != 0 {
					continue
				}
				addrs, _ := ifc.Addrs()
				if ifc.Flags&net.FlagUp != 0 || len(addrs) > 0 {
					fmt.Fprintf(os.Stderr, "unexpected active non-loopback interface: %s flags=%v addrs=%v\n", ifc.Name, ifc.Flags, addrs)
					os.Exit(15)
				}
			}
		}
		fmt.Println("net-ok")

	case "fs":
		if _, err := os.ReadFile("/etc/passwd"); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly read /etc/passwd")
			os.Exit(16)
		}
		inData, err := os.ReadFile("/input/secret.txt")
		if err != nil || string(inData) != "input-ok" {
			fmt.Fprintf(os.Stderr, "failed reading /input/secret.txt: %v\n", err)
			os.Exit(17)
		}
		if err := os.WriteFile("/input/write.txt", []byte("no"), 0o600); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly wrote /input")
			os.Exit(18)
		}
		if err := os.WriteFile("/bin/pwn", []byte("no"), 0o600); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly wrote /bin")
			os.Exit(19)
		}
		if err := os.WriteFile("/pwn", []byte("no"), 0o600); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly wrote /")
			os.Exit(19)
		}
		if _, err := os.ReadFile("/input/escape"); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly read /input/escape -> /etc/passwd")
			os.Exit(19)
		}
		scratchBin := "/scratch/execprobe"
		if err := os.WriteFile(scratchBin, []byte("#!/bin/sh\necho pwn\n"), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing /scratch: %v\n", err)
			os.Exit(20)
		}
		if err := syscall.Exec(scratchBin, []string{scratchBin}, nil); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly executed file in /scratch")
			os.Exit(21)
		}
		fmt.Println("fs-ok")

	case "priv":
		if os.Getpid() != 1 {
			fmt.Fprintf(os.Stderr, "expected PID 1 inside namespace, got %d\n", os.Getpid())
			os.Exit(22)
		}
		const prGetNoNewPrivs = 39
		val, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0)
		if errno != 0 || val != 1 {
			fmt.Fprintf(os.Stderr, "expected PR_GET_NO_NEW_PRIVS=1, got val=%d errno=%v\n", val, errno)
			os.Exit(23)
		}
		fmt.Println("priv-ok")

	case "flood":
		chunk := strings.Repeat("A", 4096)
		for i := 0; i < 64; i++ {
			fmt.Print(chunk)
		}

	case "errflood":
		chunk := strings.Repeat("E", 4096)
		for i := 0; i < 16; i++ {
			fmt.Fprint(os.Stderr, chunk)
		}

	case "diskcap":
		f, err := os.Create("/scratch/big")
		if err != nil {
			os.Exit(24)
		}
		buf := make([]byte, 256*1024)
		var writeErr error
		for i := 0; i < 16; i++ {
			if _, writeErr = f.Write(buf); writeErr != nil {
				break
			}
		}
		_ = f.Close()
		if writeErr == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly exceeded 1 MiB scratch limit")
			os.Exit(25)
		}
		fmt.Println("diskcap-ok")

	case "memcap":
		b, err := syscall.Mmap(-1, 0, 128<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
		if err == nil {
			_ = syscall.Munmap(b)
			fmt.Fprintln(os.Stderr, "unexpectedly mapped 128 MiB under 64 MiB RLIMIT_DATA")
			os.Exit(26)
		}
		fmt.Println("memcap-ok")

	case "cpuburn":
		for i := uint64(0); ; i++ {
			if i == ^uint64(0) {
				break
			}
		}

	case "repo":
		src, err := os.ReadFile("/repo/app.go")
		if err != nil || string(src) != "package app\n" {
			fmt.Fprintf(os.Stderr, "failed reading /repo/app.go: %v\n", err)
			os.Exit(27)
		}
		if _, err := os.ReadFile("/repo/escape"); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly escaped via /repo/escape symlink")
			os.Exit(28)
		}
		if err := os.WriteFile("/repo/pwn", []byte("no"), 0o600); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly wrote /repo")
			os.Exit(29)
		}
		if err := syscall.Exec("/repo/hook.sh", []string{"/repo/hook.sh"}, nil); err == nil {
			fmt.Fprintln(os.Stderr, "unexpectedly executed /repo/hook.sh")
			os.Exit(30)
		}
		fmt.Println("repo-ok")

	case "active":
		for _, target := range []struct {
			netw string
			addr string
		}{
			{"tcp4", "10.200.0.1:443"},
			{"udp4", "10.200.0.1:53"},
			{"tcp6", "[2001:db8::1]:443"},
			{"ip4:icmp", "10.200.0.1"},
			{"unix", "/tmp/ig-host.sock"},
			{"unix", "@ig-host-abstract"},
		} {
			c, err := net.DialTimeout(target.netw, target.addr, 100*time.Millisecond)
			if err == nil {
				_ = c.Close()
				fmt.Fprintf(os.Stderr, "unexpected direct network success: %s %s\n", target.netw, target.addr)
				os.Exit(31)
			}
		}
		sock := os.Getenv("SANDBOX_EGRESS_SOCKET")
		if sock != "/run/egress.sock" {
			fmt.Fprintf(os.Stderr, "unexpected socket env: %q\n", sock)
			os.Exit(32)
		}
		c, err := net.DialTimeout("unix", sock, 2*time.Second)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial %s failed: %v\n", sock, err)
			os.Exit(33)
		}
		_, _ = io.WriteString(c, "CONNECT 192.0.2.99:443 HTTP/1.1\r\nHost: x\r\n\r\n")
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.Contains(line, "403") {
			fmt.Fprintf(os.Stderr, "proxy reply %q %v\n", line, err)
			os.Exit(34)
		}
		fmt.Println("active-ok")

	case "caps":
		checkNoCaps()
		fmt.Println("caps-ok")

	case "remount":
		tryWrite("/repo")
		tryWrite("/input")
		fmt.Println("remount-ok")

	case "empty":
		if b, err := os.ReadFile(os.Args[2]); err != nil || len(b) != 0 {
			fmt.Fprintln(os.Stderr, "not empty:", string(b), err)
			os.Exit(40)
		}
		fmt.Println("empty-ok")

	case "submount":
		var st syscall.Statfs_t
		if err := syscall.Statfs("/repo/sub", &st); err != nil || st.Type != 0x01021994 { // TMPFS_MAGIC
			fmt.Fprintln(os.Stderr, "submount fixture not visible:", st.Type, err)
			os.Exit(56)
		}
		tryWrite("/repo/sub")
		fmt.Println("submount-ok")

	case "nested":
		cmd := exec.Command("/bin/target", "nested-child")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS}
		if err := cmd.Start(); err == nil {
			_ = cmd.Wait()
			fmt.Fprintln(os.Stderr, "nested user namespace was permitted via clone")
			os.Exit(48)
		}
		fl := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS)
		// A forked child is single-threaded, as unshare(CLONE_NEWUSER) requires.
		pid, _, e := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
		if e != 0 {
			fmt.Fprintln(os.Stderr, "fork:", e)
			os.Exit(49)
		}
		if pid == 0 {
			_, _, e := syscall.RawSyscall(syscall.SYS_UNSHARE, fl, 0, 0)
			code := uintptr(0)
			if e == 0 {
				code = 1
			}
			for {
				syscall.RawSyscall(syscall.SYS_EXIT_GROUP, code, 0, 0)
			}
		}
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(int(pid), &ws, 0, nil); err != nil || ws.ExitStatus() != 0 {
			fmt.Fprintln(os.Stderr, "nested user namespace was permitted via unshare", err, ws)
			os.Exit(50)
		}
		// clone3 hides its flags from seccomp, so it must look unimplemented.
		if _, _, e := syscall.RawSyscall(435, 0, 0, 0); e != syscall.ENOSYS {
			fmt.Fprintln(os.Stderr, "clone3 reachable:", e)
			os.Exit(51)
		}
		fmt.Println("nested-ok")

	case "nested-child":
		if err := syscall.Mount("tmpfs", "/scratch", "tmpfs", 0, ""); err == nil {
			fmt.Fprintln(os.Stderr, "nested namespace could mount")
		}

	case "forks":
		big := syscall.Rlimit{Cur: 4096, Max: 4096}
		if _, _, e := syscall.RawSyscall(syscall.SYS_SETRLIMIT, 6, uintptr(unsafe.Pointer(&big)), 0); e == 0 { // RLIMIT_NPROC
			fmt.Fprintln(os.Stderr, "raised RLIMIT_NPROC")
			os.Exit(52)
		}
		// Raw forks cost exactly one task each; children only sleep.
		n := 0
		for ; n < 400; n++ {
			pid, _, e := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
			if e != 0 {
				fmt.Printf("forks=%d errno=%d\n", n, int(e))
				return
			}
			if pid == 0 {
				for {
					syscall.RawSyscall6(syscall.SYS_PPOLL, 0, 0, 0, 0, 0, 0)
				}
			}
		}
		fmt.Fprintln(os.Stderr, "no fork failed after", n)
		os.Exit(53)

	case "bridge":
		checkNoCaps()
		tryWrite("/repo")
		c, err := net.DialTimeout("tcp4", strings.TrimPrefix(os.Getenv("HTTP_PROXY"), "http://"), 2*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dial bridge:", err)
			os.Exit(54)
		}
		_, _ = io.WriteString(c, "CONNECT 192.0.2.99:443 HTTP/1.1\r\nHost: x\r\n\r\n")
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.Contains(line, "403") {
			fmt.Fprintf(os.Stderr, "bridge reply %q %v\n", line, err)
			os.Exit(55)
		}
		fmt.Println("bridge-ok")

	case "families":
		// Raw calls: every family but UNIX has to be refused for its number, not
		// for a missing privilege or protocol.
		for _, nr := range []uintptr{syscall.SYS_SOCKET, syscall.SYS_SOCKETPAIR} {
			for family := uintptr(0); family < 50; family++ {
				var pair [2]int32
				for _, typ := range []uintptr{syscall.SOCK_STREAM, syscall.SOCK_DGRAM, syscall.SOCK_RAW} {
					fd, _, e := syscall.RawSyscall6(nr, family, typ, 0, uintptr(unsafe.Pointer(&pair)), 0, 0)
					if e != 0 {
						continue
					}
					if nr == syscall.SYS_SOCKET {
						fmt.Printf("socket=%d ", family)
						_ = syscall.Close(int(fd))
					} else {
						fmt.Printf("pair=%d ", family)
						_, _ = syscall.Close(int(pair[0])), syscall.Close(int(pair[1]))
					}
					break
				}
			}
		}
		fmt.Println("families-ok")

	case "hostsock":
		reached := false
		for _, path := range os.Args[2:] {
			if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
				_, _ = io.WriteString(c, "stream")
				_ = c.Close()
				reached = true
			}
			if c, err := net.DialTimeout("unixgram", path+"g", time.Second); err == nil {
				_, _ = io.WriteString(c, "datagram")
				_ = c.Close()
				reached = true
			}
			// A connected datagram pair may be connected again, to a path.
			if pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0); err == nil {
				if syscall.Connect(pair[0], &syscall.SockaddrUnix{Name: path + "g"}) == nil {
					_, _ = syscall.Write(pair[0], []byte("pair"))
					reached = true
				}
			}
		}
		if reached {
			fmt.Fprintln(os.Stderr, "reached a host socket")
			os.Exit(57)
		}
		fmt.Println("hostsock-ok")

	case "sleep":
		cmd := exec.Command("/bin/target", "sleeper")
		_ = cmd.Start()
		time.Sleep(30 * time.Second)

	case "sleeper":
		time.Sleep(30 * time.Second)

	default:
		os.Exit(3)
	}
}
`

func compileHostileProbe(t *testing.T) (string, Entry, string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("eval temp dir: %v", err)
	}
	srcDir := filepath.Join(base, "src")
	if err := os.Mkdir(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	srcPath := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcPath, []byte(hostileProbeSource), 0o600); err != nil {
		t.Fatalf("write probe source: %v", err)
	}
	binPath := filepath.Join(base, "probe")
	buildCmd := exec.Command("go", "build", "-o", binPath, srcPath)
	buildCmd.Dir = srcDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GO111MODULE=off", "GOFLAGS=")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build hostile probe: %v\n%s", err, out)
	}
	if err := os.Chmod(binPath, 0o700); err != nil {
		t.Fatalf("chmod probe: %v", err)
	}
	raw, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read probe: %v", err)
	}
	sum := sha256.Sum256(raw)
	plat := "linux/" + runtime.GOARCH
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		plat = "linux/amd64"
	}
	entry := Entry{
		Name:               "hostile-probe",
		Version:            "1.0.0",
		Class:              "offline",
		Platform:           plat,
		SHA256:             hex.EncodeToString(sum[:]),
		SourceURL:          "https://example.org/probe.tar.gz",
		VerificationMethod: "signed-checksum",
		License:            "Apache-2.0",
		Reviewer:           "ci-qualification",
		ReviewedDate:       "2026-12-19",
	}
	return binPath, entry, base
}

func TestLinuxSandboxADR0003Qualification(t *testing.T) {
	binPath, entry, base := compileHostileProbe(t)
	inDir := filepath.Join(base, "input")
	if err := os.Mkdir(inDir, 0o700); err != nil {
		t.Fatalf("mkdir input: %v", err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "secret.txt"), []byte("input-ok"), 0o400); err != nil {
		t.Fatalf("write input file: %v", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(inDir, "escape")); err != nil {
		t.Fatalf("symlink escape probe: %v", err)
	}

	t.Setenv("INFRAGUARD_TEST_HOST_SECRET", "top-secret-canary")
	r := testRunner()

	for _, action := range []string{"env", "fds", "net", "fs", "priv"} {
		t.Run(action, func(t *testing.T) {
			res, err := r.Run(context.Background(), Spec{
				Entry:    entry,
				HostPath: binPath,
				DataArgs: []string{action},
				InputDir: inDir,
				Timeout:  15 * time.Second,
			})
			if err != nil {
				t.Fatalf("sandbox action %s failed: err=%v exit=%d stderr=%s", action, err, res.ExitCode, res.Stderr)
			}
			if res.ExitCode != 0 {
				t.Fatalf("sandbox action %s exit=%d stderr=%s", action, res.ExitCode, res.Stderr)
			}
			want := action + "-ok"
			if !strings.Contains(string(res.Stdout), want) {
				t.Fatalf("stdout %q missing %q", res.Stdout, want)
			}
		})
	}

	t.Run("output-flood", func(t *testing.T) {
		res, err := r.Run(context.Background(), Spec{
			Entry:    entry,
			HostPath: binPath,
			DataArgs: []string{"flood"},
			Limits:   Limits{StdoutBytes: 8192},
			Timeout:  10 * time.Second,
		})
		if !errors.Is(err, ErrOutputLimit) || !res.Overflowed {
			t.Fatalf("expected ErrOutputLimit + Overflowed=true, got err=%v overflowed=%v", err, res.Overflowed)
		}
	})

	t.Run("stderr-flood", func(t *testing.T) {
		res, err := r.Run(context.Background(), Spec{
			Entry:    entry,
			HostPath: binPath,
			DataArgs: []string{"errflood"},
			Limits:   Limits{StderrBytes: 4096},
			Timeout:  10 * time.Second,
		})
		if !errors.Is(err, ErrOutputLimit) || !res.Overflowed {
			t.Fatalf("expected ErrOutputLimit + Overflowed=true, got err=%v overflowed=%v", err, res.Overflowed)
		}
	})

	t.Run("disk-cap", func(t *testing.T) {
		res, err := r.Run(context.Background(), Spec{
			Entry:    entry,
			HostPath: binPath,
			DataArgs: []string{"diskcap"},
			Limits:   Limits{ScratchBytes: 1 << 20},
			Timeout:  10 * time.Second,
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "diskcap-ok") {
			t.Fatalf("disk-cap failed: err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
		}
	})

	t.Run("mem-cap", func(t *testing.T) {
		res, err := r.Run(context.Background(), Spec{
			Entry:    entry,
			HostPath: binPath,
			DataArgs: []string{"memcap"},
			Limits:   Limits{MemoryBytes: 64 << 20},
			Timeout:  10 * time.Second,
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "memcap-ok") {
			t.Fatalf("mem-cap failed: err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
		}
	})

	t.Run("cpu-cap", func(t *testing.T) {
		res, err := r.Run(context.Background(), Spec{
			Entry:    entry,
			HostPath: binPath,
			DataArgs: []string{"cpuburn"},
			Timeout:  1 * time.Second,
		})
		if err == nil && res.ExitCode == 0 {
			t.Fatalf("expected cpu-bound loop to be terminated, got exit 0")
		}
	})

	t.Run("timeout-kills-process-group", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := r.Run(ctx, Spec{
			Entry:    entry,
			HostPath: binPath,
			DataArgs: []string{"sleep"},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("timeout kill took too long: %s", elapsed)
		}
	})

	t.Run("tampered-binary-rejected", func(t *testing.T) {
		badEntry := entry
		badEntry.SHA256 = fmt.Sprintf("%064x", 1)
		_, err := r.Run(context.Background(), Spec{
			Entry:    badEntry,
			HostPath: binPath,
			DataArgs: []string{"env"},
		})
		if !errors.Is(err, ErrTampered) {
			t.Fatalf("expected ErrTampered, got %v", err)
		}
	})
}

func TestLinuxSandboxM4SActiveAndRepoQualification(t *testing.T) {
	binPath, entry, base := compileHostileProbe(t)
	entry.Class = "active"
	r := testRunner()

	t.Run("repo-isolation", func(t *testing.T) {
		repoDir := filepath.Join(base, "repo")
		if err := os.Mkdir(repoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package app\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "hook.sh"), []byte("#!/bin/sh\necho pwn\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/passwd", filepath.Join(repoDir, "escape")); err != nil {
			t.Fatal(err)
		}
		res, err := r.Run(context.Background(), Spec{
			Entry:    entry,
			HostPath: binPath,
			DataArgs: []string{"repo"},
			RepoDir:  repoDir,
			Timeout:  10 * time.Second,
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "repo-ok") {
			t.Fatalf("repo isolation failed: err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
		}
	})

	t.Run("active-egress-containment", func(t *testing.T) {
		// The proxy is the only way out. What it permits is tested in netguard.
		sock, served := stubProxy(t)
		res, err := r.Run(context.Background(), Spec{
			Entry:        entry,
			HostPath:     binPath,
			DataArgs:     []string{"active"},
			EgressSocket: sock,
			Timeout:      15 * time.Second,
		})
		if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "active-ok") {
			t.Fatalf("active egress containment failed: err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
		}
		if n := served.Load(); n != 1 {
			t.Fatalf("proxy served %d requests, want 1", n)
		}
	})
}
