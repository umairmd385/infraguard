//go:build linux

package sandbox

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const goodStatus = `Name:	worker
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
`

var namespaces = []string{"user", "net", "mnt", "pid", "ipc", "uts"}

// fakeProc is the /proc state of a contained worker and of its parent.
func fakeProc(t *testing.T) (self, child string) {
	t.Helper()
	root := t.TempDir()
	self, child = filepath.Join(root, "self"), filepath.Join(root, "child")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{self + "/ns", child + "/ns", child + "/net", child + "/fd"} {
		must(os.MkdirAll(dir, 0o700))
	}
	for _, ns := range namespaces {
		must(os.Symlink(ns+":[1]", self+"/ns/"+ns))
		must(os.Symlink(ns+":[2]", child+"/ns/"+ns))
	}
	must(os.WriteFile(child+"/status", []byte(goodStatus), 0o600))
	must(os.WriteFile(child+"/net/dev", []byte("h1\nh2\n    lo: 0 0\n"), 0o600))
	must(os.WriteFile(child+"/net/route", []byte("Iface\tDestination\n"), 0o600))
	for fd, target := range map[string]string{"0": "/dev/null", "1": "/dev/null", "2": "pipe:[1]", "5": "socket:[2]", "6": "anon_inode:[eventpoll]"} {
		must(os.Symlink(target, child+"/fd/"+fd))
	}
	return self, child
}

// Each thing the parent checks, broken one at a time, refuses the worker.
func TestContainmentCheckRefusesEveryGap(t *testing.T) {
	self, child := fakeProc(t)
	if err := checkContainment(self, child); err != nil {
		t.Fatalf("a contained worker is refused: %v", err)
	}
	status := func(old, new string) func(string) error {
		return func(child string) error {
			return os.WriteFile(child+"/status", []byte(strings.Replace(goodStatus, old, new, 1)), 0o600)
		}
	}
	link := func(name, target string) func(string) error {
		return func(child string) error {
			_ = os.Remove(child + "/" + name)
			return os.Symlink(target, child+"/"+name)
		}
	}
	file := func(name, body string) func(string) error {
		return func(child string) error { return os.WriteFile(child+"/"+name, []byte(body), 0o600) }
	}
	remove := func(name string) func(string) error {
		return func(child string) error { return os.RemoveAll(child + "/" + name) }
	}
	gaps := map[string]func(string) error{
		"privileges may be gained": status("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
		"no seccomp filter":        status("Seccomp:\t2", "Seccomp:\t0"),
		"line missing":             status("Seccomp:\t2\n", ""),
		"second interface":         file("net/dev", "h1\nh2\n    lo: 0 0\n  eth0: 0 0\n"),
		"wrong interface":          file("net/dev", "h1\nh2\n  eth0: 0 0\n"),
		"a route":                  file("net/route", "Iface\tDestination\neth0\t00000000\n"),
		"host file held":           link("fd/7", "/etc/passwd"),
		"host directory held":      link("fd/7", "/"),
		"second socket":            link("fd/7", "socket:[3]"),
		"no channel":               remove("fd/5"),
		"no status":                remove("status"),
		"no interface list":        remove("net/dev"),
		"no route table":           remove("net/route"),
		"no descriptor list":       remove("fd"),
	}
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		gaps["capability in "+set] = status(set+":\t0000000000000000", set+":\t0000000000000400")
	}
	for _, ns := range namespaces {
		gaps["shared "+ns+" namespace"] = link("ns/"+ns, ns+":[1]")
		gaps["unreadable "+ns+" namespace"] = remove("ns/" + ns)
	}
	for name, open := range gaps {
		self, child := fakeProc(t)
		if err := open(child); err != nil {
			t.Fatal(err)
		}
		if checkContainment(self, child) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A start that is cut short, at any point of it, never yields a worker.
func TestWorkerThatCannotStartIsRefused(t *testing.T) {
	for _, after := range []time.Duration{0, time.Millisecond, 5 * time.Millisecond, 25 * time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), after)
		w, err := StartWorker(ctx, "test-hang", Limits{})
		if err == nil {
			// It beat the deadline; the deadline still ends it.
			<-ctx.Done()
			if w.Wait() == nil {
				t.Errorf("%s: worker outlived its deadline", after)
			}
		} else if !errors.Is(err, ErrIsolation) {
			t.Errorf("%s: %v", after, err)
		}
		cancel()
	}
}

const brokerDeathEnv = "INFRAGUARD_TEST_BROKER_DEATH"

// The broker is killed outright: the kernel takes the worker with it.
func TestWorkerDiesWithItsBroker(t *testing.T) {
	if os.Getenv(brokerDeathEnv) != "" {
		w, err := StartWorker(context.Background(), "test-hang", Limits{})
		if err != nil {
			os.Stdout.WriteString("refused\n")
			return
		}
		os.Stdout.WriteString(strconv.Itoa(w.proc.Pid) + "\n")
		time.Sleep(time.Minute)
		return
	}
	parent := exec.Command(os.Args[0], "-test.run=^TestWorkerDiesWithItsBroker$")
	parent.Env = append(os.Environ(), brokerDeathEnv+"=1")
	out, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Process.Kill() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if line == "refused\n" {
		if os.Getenv("INFRAGUARD_QUALIFY") != "" {
			t.Fatal("isolation unavailable")
		}
		t.Skip("isolation unavailable")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Kill(pid, 0); err != nil {
		t.Fatalf("worker is not running: %v", err)
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, out)
	_ = parent.Wait()
	// Gone, or a zombie not yet reaped by its new parent.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if errors.Is(err, os.ErrNotExist) || strings.Contains(string(stat), ") Z ") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker %d survived its broker", pid)
		}
	}
}
