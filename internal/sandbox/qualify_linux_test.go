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
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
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

	t.Setenv("INFRAGUARD_TEST_HOST_SECRET", "top-secret-canary")
	r := Runner{}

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
