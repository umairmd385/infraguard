//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// hardenDirs returns input and repository directories holding one file each.
func hardenDirs(t *testing.T, base string) (in, repo string) {
	t.Helper()
	in, repo = filepath.Join(base, "input"), filepath.Join(base, "repo")
	for _, d := range []string{in, repo} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "keep"), []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return in, repo
}

func assertUntouched(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil || len(ents) != 1 {
			t.Errorf("host directory %s was modified: entries=%v err=%v", d, ents, err)
		}
	}
}

func TestSandboxCannotRegainWriteAccess(t *testing.T) {
	binPath, entry, base := compileHostileProbe(t)
	in, repo := hardenDirs(t, base)
	for _, action := range []string{"caps", "remount", "nested"} {
		t.Run(action, func(t *testing.T) {
			res, err := testRunner().Run(context.Background(), Spec{
				Entry: entry, HostPath: binPath, DataArgs: []string{action},
				InputDir: in, RepoDir: repo, Timeout: 15 * time.Second,
			})
			if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), action+"-ok") {
				t.Errorf("%s: err=%v exit=%d stdout=%q stderr=%s", action, err, res.ExitCode, res.Stdout, res.Stderr)
			}
		})
	}
	assertUntouched(t, in, repo)
}

func TestSandboxProcessLimitEnforced(t *testing.T) {
	binPath, entry, _ := compileHostileProbe(t)
	for _, limit := range []int{40, 100} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			res, err := testRunner().Run(context.Background(), Spec{
				Entry: entry, HostPath: binPath, DataArgs: []string{"forks"},
				Limits: Limits{Procs: limit}, Timeout: 15 * time.Second,
			})
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
			}
			var n, errno int
			if _, err := fmt.Sscanf(string(res.Stdout), "forks=%d errno=%d", &n, &errno); err != nil {
				t.Fatalf("stdout %q: %v", res.Stdout, err)
			}
			// The probe's own threads use part of the allowance.
			if n >= limit || n < limit/4 {
				t.Fatalf("limit %d allowed %d forks", limit, n)
			}
			t.Logf("limit=%d forks=%d errno=%d", limit, n, errno)
		})
	}
}

// stubProxy stands in for the host egress proxy: it answers 403 to everything
// and counts what it served.
func stubProxy(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ig-q-*") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "e.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	var served atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			served.Add(1)
			_, _ = c.Read(make([]byte, 1024))
			_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
			_ = c.Close()
		}
	}()
	return sock, &served
}

func TestSandboxBridgeTargetIsUnprivileged(t *testing.T) {
	binPath, entry, base := compileHostileProbe(t)
	entry.Class = "active"
	in, repo := hardenDirs(t, base)
	sock, _ := stubProxy(t)
	res, err := testRunner().Run(context.Background(), Spec{
		Entry: entry, HostPath: binPath, DataArgs: []string{"bridge"}, RepoDir: repo, EgressSocket: sock,
		EgressCapability: EgressCapability{
			Transport: "http-connect-loopback", ProxyMechanism: "loopback-bridge",
			DNSBehavior: "proxy-enforced", RedirectPolicy: "disabled", RequiresProxyProof: true,
		},
		Timeout: 15 * time.Second,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "bridge-ok") {
		t.Errorf("err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
	}
	assertUntouched(t, in, repo)
}

func TestRunnerRefusesRoot(t *testing.T) {
	binPath, entry, _ := compileHostileProbe(t)
	for name, ids := range map[string][2]int{"root": {0, 0}, "setuid-root": {1000, 0}, "dropped-euid": {0, 1000}} {
		t.Run(name, func(t *testing.T) {
			r := Runner{ids: func() (int, int) { return ids[0], ids[1] }}
			res, err := r.Run(context.Background(), Spec{Entry: entry, HostPath: binPath, DataArgs: []string{"env"}})
			if !errors.Is(err, ErrRoot) || len(res.Stdout) != 0 {
				t.Fatalf("expected ErrRoot and no execution, got err=%v stdout=%q", err, res.Stdout)
			}
		})
	}
}

// A repository may contain other mounts; they must become read-only too. The
// test re-executes itself in a namespace where it may mount one.
func TestSandboxSubmountsAreReadOnly(t *testing.T) {
	const marker = "IG_TEST_SUBMOUNT"
	if os.Getenv(marker) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestSandboxSubmountsAreReadOnly$", "-test.v")
		cmd.Env = append(os.Environ(), marker+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
			AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN},
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	binPath, entry, base := compileHostileProbe(t)
	_, repo := hardenDirs(t, base)
	sub := filepath.Join(repo, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", sub, "tmpfs", 0, "mode=0777"); err != nil {
		t.Fatalf("mount fixture: %v", err)
	}
	defer func() { _ = unix.Unmount(sub, unix.MNT_DETACH) }()
	res, err := testRunner().Run(context.Background(), Spec{
		Entry: entry, HostPath: binPath, DataArgs: []string{"submount"}, RepoDir: repo, Timeout: 15 * time.Second,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "submount-ok") {
		t.Fatalf("err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
	}
}

var bridged = EgressCapability{
	Transport: "http-connect-loopback", ProxyMechanism: "loopback-bridge",
	DNSBehavior: "proxy-enforced", RedirectPolicy: "disabled", RequiresProxyProof: true,
}

// Only what a run needs: nothing offline, the proxy's socket, or the bridge.
func TestSandboxAllowsOnlyTheSocketFamiliesOfTheRun(t *testing.T) {
	binPath, entry, _ := compileHostileProbe(t)
	entry.Class = "active"
	sock, _ := stubProxy(t)
	for name, c := range map[string]struct {
		sock string
		cap  EgressCapability
		want string
	}{
		"offline":     {"", EgressCapability{}, "families-ok"},
		"unix socket": {sock, EgressCapability{}, "socket=1 pair=1 families-ok"},
		"bridge":      {sock, bridged, "socket=2 socket=10 families-ok"},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := testRunner().Run(context.Background(), Spec{
				Entry: entry, HostPath: binPath, DataArgs: []string{"families"},
				EgressSocket: c.sock, EgressCapability: c.cap, Timeout: 15 * time.Second,
			})
			if got := strings.TrimSpace(string(res.Stdout)); err != nil || res.ExitCode != 0 || got != c.want {
				t.Errorf("err=%v exit=%d families %q, want %q, stderr=%s", err, res.ExitCode, got, c.want, res.Stderr)
			}
		})
	}
}

// A socket inside a scanned directory leads out of the sandbox past the proxy.
func TestSandboxCannotReachASocketInItsInput(t *testing.T) {
	binPath, entry, _ := compileHostileProbe(t)
	entry.Class = "active"
	base, err := os.MkdirTemp("", "ig-s-*") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	in, repo := hardenDirs(t, base)
	var reached atomic.Int64
	for _, dir := range []string{in, repo} {
		ln, err := net.Listen("unix", filepath.Join(dir, "s"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				reached.Add(1)
				_ = c.Close()
			}
		}()
		pc, err := net.ListenPacket("unixgram", filepath.Join(dir, "sg"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			for {
				if _, _, err := pc.ReadFrom(make([]byte, 64)); err != nil {
					return
				}
				reached.Add(1)
			}
		}()
	}
	sock, _ := stubProxy(t)
	spec := Spec{
		Entry: entry, HostPath: binPath, DataArgs: []string{"hostsock", "/input/s", "/repo/s"},
		InputDir: in, RepoDir: repo, Timeout: 15 * time.Second,
	}
	for name, c := range map[string]struct {
		sock string
		cap  EgressCapability
	}{"offline": {}, "bridge": {sock, bridged}} {
		t.Run(name, func(t *testing.T) {
			spec := spec
			spec.EgressSocket, spec.EgressCapability = c.sock, c.cap
			res, err := testRunner().Run(context.Background(), spec)
			if err != nil || res.ExitCode != 0 || !strings.Contains(string(res.Stdout), "hostsock-ok") {
				t.Errorf("err=%v exit=%d stdout=%q stderr=%s", err, res.ExitCode, res.Stdout, res.Stderr)
			}
		})
	}
	// This mode needs UNIX sockets for its proxy, so it may not have a directory.
	t.Run("unix socket", func(t *testing.T) {
		for _, dirs := range [][2]string{{in, ""}, {"", repo}} {
			spec := spec
			spec.EgressSocket, spec.InputDir, spec.RepoDir = sock, dirs[0], dirs[1]
			if res, err := testRunner().Run(context.Background(), spec); !errors.Is(err, ErrInjection) || len(res.Stdout) != 0 {
				t.Errorf("%q: err=%v exit=%d stderr=%s", dirs, err, res.ExitCode, res.Stderr)
			}
		}
	})
	time.Sleep(50 * time.Millisecond)
	if n := reached.Load(); n != 0 {
		t.Errorf("the host sockets were reached %d times", n)
	}
}
