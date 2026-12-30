//go:build linux

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	workerChannelFD = 5
	workerReady     = "isolated\n"
)

// archSyscalls is filled in per architecture. Where there is no seccomp filter
// it stays empty, and no worker starts.
var archSyscalls []uint32

// Worker is one isolated run of a registered WorkerFunc. Read and Write reach
// it over a socket pair made for this run.
type Worker struct {
	*os.File
	proc   *os.Process
	done   chan struct{}
	err    error
	stderr *boundedWriter
	stop   func() bool
}

// StartWorker re-executes this program inside fresh namespaces and runs the
// named worker there. It returns only after containment has been probed and
// after this process has checked the child's state itself. The worker is killed
// when ctx ends or when this process dies.
func StartWorker(ctx context.Context, name string, limits Limits) (*Worker, error) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return nil, fmt.Errorf("%w: %w", ErrIsolation, ErrRoot)
	}
	if workers[name] == nil {
		return nil, fmt.Errorf("%w: unknown worker", ErrIsolation)
	}
	limits, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}
	helper, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIsolation, err)
	}
	if err := (&Canary{}).check(ctx, helper); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIsolation, err)
	}
	// The child mounts its root here, in its own mount namespace, so this stays
	// empty. It must exist until the child has reported.
	newRoot, err := os.MkdirTemp("", "ig-wrk-*")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIsolation, err)
	}
	defer func() { _ = os.Remove(newRoot) }()
	w, err := startWorker(ctx, helper, name, newRoot, limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIsolation, err)
	}
	if err := w.verify(ctx); err != nil {
		w.Kill()
		_ = w.Wait()
		return nil, fmt.Errorf("%w: %w: %s", ErrIsolation, err, w.stderr.Bytes())
	}
	return w, nil
}

func startWorker(ctx context.Context, helper, name, newRoot string, limits Limits) (*Worker, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	host := os.NewFile(uintptr(fds[0]), "worker-channel")
	child := os.NewFile(uintptr(fds[1]), "worker-channel-child")
	defer func() { _ = child.Close() }()

	cpu := uint64(MaxTimeout / time.Second)
	if dl, ok := ctx.Deadline(); ok {
		cpu = uint64(max(time.Until(dl), time.Second)/time.Second) + 1
	}
	payload, err := json.Marshal(initPayload{NewRoot: newRoot, Limits: limits, CPUSeconds: cpu, Worker: name})
	if err != nil {
		_ = host.Close()
		return nil, err
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		_ = host.Close()
		return nil, err
	}
	defer func() { _ = devNull.Close() }()
	pr, pw, err := os.Pipe()
	if err != nil {
		_ = host.Close()
		return nil, err
	}
	defer func() { _ = pr.Close() }()
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = host.Close()
		_ = pw.Close()
		return nil, err
	}
	go func() {
		_, _ = pw.Write(payload)
		_ = pw.Close()
	}()

	// FD 3 is the sandbox's target slot, unused by a worker. No host
	// environment is passed; GODEBUG stops the runtime keeping cgroup files of
	// the host open across the root change.
	proc, err := os.StartProcess(helper, []string{helper, initArg}, &os.ProcAttr{
		Env:   []string{"GODEBUG=containermaxprocs=0,updatemaxprocs=0"},
		Files: []*os.File{devNull, devNull, errW, devNull, pr, child},
		Sys:   sandboxAttr(),
	})
	_ = errW.Close()
	if err != nil {
		_ = host.Close()
		_ = errR.Close()
		return nil, err
	}
	w := &Worker{File: host, proc: proc, done: make(chan struct{}),
		stderr: &boundedWriter{limit: 64 << 10}}
	w.stop = context.AfterFunc(ctx, w.Kill)
	go func() {
		defer close(w.done)
		_, _ = io.Copy(w.stderr, errR)
		_ = errR.Close()
		ps, err := proc.Wait()
		switch {
		case err != nil:
			w.err = err
		case !ps.Success():
			w.err = fmt.Errorf("worker: %s", ps)
		}
	}()
	return w, nil
}

// verify waits for the child's own report, then reads the child's state from
// the kernel. The second does not rely on anything the child says.
func (w *Worker) verify(ctx context.Context) error {
	if err := w.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	line, err := bufio.NewReaderSize(io.LimitReader(w.File, int64(len(workerReady))), 16).ReadString('\n')
	if err != nil || line != workerReady {
		return fmt.Errorf("worker did not report isolation: %v", err)
	}
	if err := w.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := checkContainment("/proc/self", "/proc/"+strconv.Itoa(w.proc.Pid)); err != nil {
		return err
	}
	// Tell it to begin.
	_, err = w.Write([]byte{1})
	return err
}

// checkContainment reads a child's state from dir, its /proc directory, and
// compares its namespaces with those of self.
func checkContainment(self, dir string) error {
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return err
	}
	want := map[string]string{"NoNewPrivs": "1", "Seccomp": "2", "CapInh": "0000000000000000",
		"CapPrm": "0000000000000000", "CapEff": "0000000000000000", "CapBnd": "0000000000000000",
		"CapAmb": "0000000000000000"}
	for _, l := range strings.Split(string(status), "\n") {
		k, v, _ := strings.Cut(l, ":")
		if expect, ok := want[k]; ok {
			if strings.TrimSpace(v) != expect {
				return fmt.Errorf("worker %s is %q", k, strings.TrimSpace(v))
			}
			delete(want, k)
		}
	}
	if len(want) != 0 {
		return errors.New("worker status is incomplete")
	}
	for _, ns := range []string{"user", "net", "mnt", "pid", "ipc", "uts"} {
		mine, err := os.Readlink(self + "/ns/" + ns)
		if err != nil {
			return err
		}
		theirs, err := os.Readlink(dir + "/ns/" + ns)
		if err != nil {
			return err
		}
		if mine == theirs {
			return fmt.Errorf("worker shares the %s namespace", ns)
		}
	}
	devices, err := os.ReadFile(dir + "/net/dev")
	if err != nil {
		return err
	}
	// Two header lines, then one line per interface.
	lines := strings.Split(strings.TrimSpace(string(devices)), "\n")
	if len(lines) != 3 || !strings.HasPrefix(strings.TrimSpace(lines[2]), "lo:") {
		return errors.New("worker has a network interface other than loopback")
	}
	routes, err := os.ReadFile(dir + "/net/route")
	if err != nil || len(strings.Split(strings.TrimSpace(string(routes)), "\n")) > 1 {
		return fmt.Errorf("worker has a route: %v", err)
	}
	fds, err := os.ReadDir(dir + "/fd")
	if err != nil {
		return err
	}
	sockets := 0
	for _, fd := range fds {
		target, err := os.Readlink(dir + "/fd/" + fd.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		switch {
		case err != nil:
			return err
		case strings.HasPrefix(target, "socket:"):
			sockets++
		case target == "/dev/null", target == "/null", strings.HasPrefix(target, "pipe:"),
			target == "anon_inode:[eventpoll]", target == "anon_inode:[eventfd]":
		default:
			return fmt.Errorf("worker holds an unexpected descriptor %s -> %s", fd.Name(), target)
		}
	}
	if sockets != 1 {
		return fmt.Errorf("worker holds %d sockets", sockets)
	}
	return nil
}

// Wait blocks until the worker has exited and releases the channel.
func (w *Worker) Wait() error {
	<-w.done
	w.stop()
	_ = w.Close()
	return w.err
}

// Kill ends the worker at once. It is pid 1 of its namespace, so nothing it
// started could outlive it.
func (w *Worker) Kill() { _ = w.proc.Kill() }

// closeInherited closes every descriptor the caller left inheritable. A worker
// does not exec, so close-on-exec would never act. Anonymous inodes are this
// runtime's own event descriptors and stay. It needs the host's /proc, so it
// runs before the root changes.
func closeInherited() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("list descriptors: %w", err)
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd <= workerChannelFD {
			continue
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT != 0 {
			_ = unix.Close(fd)
		}
	}
	return nil
}

// runWorker is the child's end, after the sandbox root is in place.
func runWorker(name string, limits Limits) error {
	fn := workers[name]
	if fn == nil {
		return errors.New("unknown worker")
	}
	ch := os.NewFile(workerChannelFD, "worker-channel")
	defer func() { _ = ch.Close() }()

	lim := unix.Rlimit{Cur: uint64(limits.MemoryBytes), Max: uint64(limits.MemoryBytes)}
	if err := unix.Setrlimit(unix.RLIMIT_DATA, &lim); err != nil {
		return fmt.Errorf("setrlimit data: %w", err)
	}
	if err := dropPrivileges(nil); err != nil {
		return err
	}
	if err := installWorkerFilter(); err != nil {
		return err
	}
	if _, err := io.WriteString(ch, workerReady); err != nil {
		return err
	}
	var begin [1]byte
	if _, err := io.ReadFull(ch, begin[:]); err != nil {
		return err
	}
	return fn(ch)
}

// installWorkerFilter narrows the scanner filter further: a worker never
// executes a program, starts a process or addresses a socket. Its one channel
// is already connected.
func installWorkerFilter() error {
	const (
		load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
		deny = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	)
	denied := []uint32{unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_CONNECT, unix.SYS_BIND,
		unix.SYS_LISTEN, unix.SYS_ACCEPT4, unix.SYS_SENDTO, unix.SYS_SENDMSG,
		unix.SYS_SENDMMSG}
	denied = append(denied, archSyscalls...)
	f := []unix.SockFilter{{Code: load, K: 0}}
	for _, nr := range slices.Compact(denied) {
		f = append(f, unix.SockFilter{Code: jeq, Jf: 1, K: nr}, unix.SockFilter{Code: ret, K: deny})
	}
	// clone only to make a thread. The architecture was checked by the filter
	// installed first, and clone3 is refused there.
	f = append(f,
		unix.SockFilter{Code: jeq, Jf: 3, K: unix.SYS_CLONE},
		unix.SockFilter{Code: load, K: 16},
		unix.SockFilter{Code: jset, Jt: 1, K: unix.CLONE_THREAD},
		unix.SockFilter{Code: ret, K: deny},
		unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW},
	)
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if errno != 0 || tid != 0 {
		return fmt.Errorf("install worker filter: thread %d: %w", tid, syscall.Errno(errno))
	}
	return nil
}
