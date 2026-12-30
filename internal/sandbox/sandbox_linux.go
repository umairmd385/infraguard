//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/netguard"
)

const initArg = "--infraguard-sandbox-init"

type initPayload struct {
	NewRoot        string   `json:"new_root"`
	Argv           []string `json:"argv"`
	Env            []string `json:"env"`
	InputDir       string   `json:"input_dir,omitempty"`
	HasInput       bool     `json:"has_input"`
	RepoDir        string   `json:"repo_dir,omitempty"`
	HasRepo        bool     `json:"has_repo"`
	EgressSocket   string   `json:"egress_socket,omitempty"`
	HasEgress      bool     `json:"has_egress"`
	LoopbackBridge bool     `json:"loopback_bridge,omitempty"`
	Limits         Limits   `json:"limits"`
	CPUSeconds     uint64   `json:"cpu_seconds"`
	BinaryMode     uint32   `json:"binary_mode"`
	MaskFiles      []string `json:"mask_files,omitempty"`
	CanaryPort     int      `json:"canary_port,omitempty"`
	Worker         string   `json:"worker,omitempty"` // run this registered worker instead of a target
}

// openSafeBinary verifies symlink-free ancestor directories, regular file ownership
// (root or current euid), and no group/world write permissions using Linux openat2.
func openSafeBinary(hostPath string) (*os.File, error) {
	if err := checkNoSymlinks(hostPath, false); err != nil {
		return nil, err
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, hostPath, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: openat2 refused binary: %v", ErrTampered, err)
	}
	f := os.NewFile(uintptr(fd), hostPath)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: fstat failed: %v", ErrTampered, err)
	}
	euid := uint32(os.Geteuid())
	if st.Mode&unix.S_IFMT != unix.S_IFREG || (st.Uid != 0 && st.Uid != euid) || st.Mode&0o022 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: unsafe binary ownership or mode %#o", ErrTampered, st.Mode&0o7777)
	}
	return f, nil
}

func runSandboxed(ctx context.Context, spec Spec, binFile *os.File, argv, env []string, limits Limits) (Result, error) {
	helper := spec.HelperBinary
	if helper == "" {
		var err error
		if helper, err = os.Executable(); err != nil {
			return Result{}, err
		}
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = pr.Close() }()

	devNull, err := os.OpenFile("/dev/null", os.O_RDONLY, 0)
	if err != nil {
		_ = pw.Close()
		return Result{}, err
	}
	defer func() { _ = devNull.Close() }()

	cpuSec := uint64(DefaultTimeout / time.Second)
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			cpuSec = 1
		} else {
			cpuSec = uint64((rem + time.Second - 1) / time.Second)
		}
	}
	newRoot, err := os.MkdirTemp("", "ig-sbx-*")
	if err != nil {
		_ = pw.Close()
		return Result{}, err
	}
	defer func() { _ = os.RemoveAll(newRoot) }()

	_, loopBridge, _ := spec.EgressCapability.Validate(spec.EgressSocket != "")
	payload := initPayload{
		NewRoot:        newRoot,
		Argv:           argv,
		Env:            env,
		InputDir:       spec.InputDir,
		HasInput:       spec.InputDir != "",
		RepoDir:        spec.RepoDir,
		HasRepo:        spec.RepoDir != "",
		EgressSocket:   spec.EgressSocket,
		HasEgress:      spec.EgressSocket != "",
		LoopbackBridge: loopBridge,
		Limits:         limits,
		CPUSeconds:     cpuSec,
		BinaryMode:     0o500,
		MaskFiles:      spec.MaskFiles,
		CanaryPort:     spec.canaryPort,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		_ = pw.Close()
		return Result{}, err
	}
	go func() {
		_, _ = pw.Write(encoded)
		_ = pw.Close()
	}()

	outR, outW, err := os.Pipe()
	if err != nil {
		_ = pw.Close()
		return Result{}, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		_ = pw.Close()
		return Result{}, err
	}

	var killOnce sync.Once
	var proc *os.Process
	killGroup := func() {
		killOnce.Do(func() {
			if proc != nil && proc.Pid > 0 {
				_ = syscall.Kill(-proc.Pid, syscall.SIGKILL)
			}
		})
	}

	// Pass binary on FD 3 and sealed init payload on FD 4; host env is never forwarded.
	proc, err = os.StartProcess(helper, []string{helper, initArg}, &os.ProcAttr{
		Env:   []string{},
		Files: []*os.File{devNull, outW, errW, binFile, pr},
		Sys:   sandboxAttr(),
	})
	_ = outW.Close()
	_ = errW.Close()
	_ = pr.Close()
	_ = devNull.Close()
	if err != nil {
		_ = outR.Close()
		_ = errR.Close()
		_ = pw.Close()
		return Result{}, err
	}

	stdoutW := &boundedWriter{limit: limits.StdoutBytes, onOverflow: killGroup}
	stderrW := &boundedWriter{limit: limits.StderrBytes, onOverflow: killGroup}

	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		defer func() { _ = outR.Close() }()
		_, _ = io.Copy(stdoutW, outR)
	}()
	go func() {
		defer ioWG.Done()
		defer func() { _ = errR.Close() }()
		_, _ = io.Copy(stderrW, errR)
	}()

	stopWatch := context.AfterFunc(ctx, killGroup)
	ps, waitErr := proc.Wait()
	stopWatch()
	killGroup()
	ioWG.Wait()

	outBytes := stdoutW.Bytes()
	errBytes := stderrW.Bytes()
	if stdoutW.Overflowed() || stderrW.Overflowed() {
		return Result{ExitCode: -1, Stdout: outBytes, Stderr: errBytes, Overflowed: true}, ErrOutputLimit
	}
	if ctx.Err() != nil {
		return Result{ExitCode: -1, Stdout: outBytes, Stderr: errBytes}, ctx.Err()
	}
	if waitErr != nil {
		return Result{ExitCode: -1, Stdout: outBytes, Stderr: errBytes}, waitErr
	}
	return Result{ExitCode: ps.ExitCode(), Stdout: outBytes, Stderr: errBytes}, nil
}

// sandboxAttr puts a child in new namespaces as the only user of them.
func sandboxAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER |
			syscall.CLONE_NEWNET |
			syscall.CLONE_NEWNS |
			syscall.CLONE_NEWPID |
			syscall.CLONE_NEWIPC |
			syscall.CLONE_NEWUTS,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
		Setpgid:                    true,
		Pdeathsig:                  unix.SIGKILL,
	}
}

// EnterInit executes inside fresh Linux namespaces before running the verified target.
// Host code calls EnterInit at process startup before initializing other state.
func EnterInit(args []string) (bool, int) {
	if len(args) != 2 || args[1] != initArg {
		return false, 0
	}
	if err := runInitChild(); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox init failed:", err)
		return true, 1
	}
	return true, 0
}

func runInitChild() error {
	// Pin this goroutine to one OS thread so per-thread attributes such as
	// PR_SET_NO_NEW_PRIVS and rlimits are preserved into unix.Exec.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// FD 3 = verified target binary; FD 4 = sealed JSON config.
	binFD := os.NewFile(3, "target-bin")
	cfgFD := os.NewFile(4, "sandbox-cfg")
	cfgBytes, err := io.ReadAll(io.LimitReader(cfgFD, 1<<20))
	_ = cfgFD.Close()
	if err != nil {
		_ = binFD.Close()
		return err
	}
	var cfg initPayload
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		_ = binFD.Close()
		return err
	}

	if cfg.Worker != "" {
		if err := closeInherited(); err != nil {
			return err
		}
	}

	// Isolate mount propagation before creating and pivoting onto a private tmpfs.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("mount private /: %w", err)
	}
	newRoot := cfg.NewRoot
	if newRoot == "" || !filepath.IsAbs(newRoot) {
		return fmt.Errorf("invalid sandbox root")
	}
	if err := unix.Mount("tmpfs", newRoot, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=300m,mode=0755"); err != nil {
		return fmt.Errorf("mount root tmpfs: %w", err)
	}

	for _, sub := range []struct {
		rel  string
		mode os.FileMode
	}{
		{"bin", 0o555},
		{"scratch", 0o700},
		{"input", 0o555},
		{"repo", 0o555},
		{"run", 0o555},
		{".oldroot", 0o700},
	} {
		if err := os.Mkdir(filepath.Join(newRoot, sub.rel), sub.mode); err != nil {
			return err
		}
	}
	// Separate bounded noexec tmpfs for scratch so tool writes cannot exceed ScratchBytes or execute.
	scratchOpts := "size=" + strconv.FormatInt(cfg.Limits.ScratchBytes, 10) + ",mode=0700"
	if err := unix.Mount("tmpfs", filepath.Join(newRoot, "scratch"), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, scratchOpts); err != nil {
		return fmt.Errorf("mount scratch tmpfs: %w", err)
	}

	// Materialize the verified binary read-only inside the isolated tmpfs.
	targetCopy := filepath.Join(newRoot, "bin", "target")
	dst, err := os.OpenFile(targetCopy, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o500)
	if err != nil {
		_ = binFD.Close()
		return err
	}
	if _, err := io.Copy(dst, io.LimitReader(binFD, maxBinarySize+1)); err != nil {
		_ = dst.Close()
		_ = binFD.Close()
		return err
	}
	_ = binFD.Close()
	if err := dst.Close(); err != nil {
		return err
	}

	if cfg.HasInput {
		if err := bindReadOnlyDir(cfg.InputDir, filepath.Join(newRoot, "input")); err != nil {
			return fmt.Errorf("input mount: %w", err)
		}
	}
	if cfg.HasRepo {
		if err := bindReadOnlyDir(cfg.RepoDir, filepath.Join(newRoot, "repo")); err != nil {
			return fmt.Errorf("repo mount: %w", err)
		}
	}
	if err := maskFiles(newRoot, cfg.MaskFiles); err != nil {
		return fmt.Errorf("mask: %w", err)
	}
	if cfg.HasEgress {
		dstSock := filepath.Join(newRoot, "run", "egress.sock")
		sf, err := os.OpenFile(dstSock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_ = sf.Close()
		if err := unix.Mount(cfg.EgressSocket, dstSock, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind egress socket: %w", err)
		}
	}

	oldRoot := filepath.Join(newRoot, ".oldroot")
	if err := unix.PivotRoot(newRoot, oldRoot); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Chdir("/scratch"); err != nil {
		return fmt.Errorf("chdir /scratch: %w", err)
	}
	if err := unix.Unmount("/.oldroot", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("unmount oldroot: %w", err)
	}
	_ = os.Remove("/.oldroot")
	// Freeze the container rootfs (including /bin) read-only so namespace UID 0
	// with CAP_DAC_OVERRIDE cannot modify files outside /scratch.
	if err := unix.Mount("", "/", "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		return fmt.Errorf("remount root ro: %w", err)
	}

	// Enforce non-escalating privileges and resource limits before execve.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	// Mark descriptors >= 3 FD_CLOEXEC so execve closes them atomically without
	// closing Go's netpoll epoll FD while sysmon is still running pre-execve.
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("mark descriptors close-on-exec: %w", err)
	}
	if err := setRLimits(cfg.Limits, cfg.CPUSeconds); err != nil {
		return err
	}
	limitCPUs(cfg.Limits.Procs)

	// The memory limit counts this process too, so one that goes on running
	// takes it here and one that only has to start the target takes it last.
	if cfg.Worker != "" {
		return runWorker(cfg.Worker, cfg.Limits)
	}
	if cfg.CanaryPort != 0 || cfg.LoopbackBridge {
		lim := unix.Rlimit{Cur: uint64(cfg.Limits.MemoryBytes), Max: uint64(cfg.Limits.MemoryBytes)}
		if err := unix.Setrlimit(unix.RLIMIT_DATA, &lim); err != nil {
			return fmt.Errorf("setrlimit %d: %w", unix.RLIMIT_DATA, err)
		}
	}

	if cfg.CanaryPort != 0 {
		return runCanaryProbes(cfg.CanaryPort)
	}

	if cfg.LoopbackBridge {
		if !cfg.HasEgress {
			return fmt.Errorf("loopback bridge requires egress socket")
		}
		proxyAddr, closeBridge, err := netguard.EnableLoopbackAndBridge("/run/egress.sock")
		if err != nil {
			return fmt.Errorf("start loopback bridge: %w", err)
		}
		defer closeBridge()
		// Bringing up loopback needed CAP_NET_ADMIN; nothing after this does.
		inet := []uint32{unix.AF_INET, unix.AF_INET6}
		if err := dropPrivileges(append([]uint32{unix.AF_UNIX}, inet...)); err != nil {
			return err
		}
		// The bridge dials the proxy's UNIX socket from other threads. The target
		// is started from this one, and must not: a UNIX socket in its input would
		// lead past the proxy.
		if err := installSeccomp(inet, 0); err != nil {
			return err
		}
		proxyURL := "http://" + proxyAddr
		childEnv := append([]string(nil), cfg.Env...)
		childEnv = append(childEnv,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"NO_PROXY=",
			"no_proxy=",
		)
		for i, arg := range cfg.Argv {
			if arg == ProxyPlaceholder {
				cfg.Argv[i] = proxyURL
			}
		}
		// Stdin is already the host's /dev/null; the new root has no /dev.
		p, err := os.StartProcess("/bin/target", cfg.Argv, &os.ProcAttr{
			Env:   childEnv,
			Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
			Sys: &syscall.SysProcAttr{
				Pdeathsig: unix.SIGKILL,
			},
		})
		if err != nil {
			return err
		}
		ps, werr := p.Wait()
		if werr != nil {
			return werr
		}
		if ps.ExitCode() != 0 {
			os.Exit(ps.ExitCode())
		}
		return nil
	}

	var families []uint32
	if cfg.HasEgress {
		families = []uint32{unix.AF_UNIX}
	}
	if err := dropPrivileges(families); err != nil {
		return err
	}
	return execUnderMemoryLimit("/bin/target", cfg.Argv, cfg.Env, uint64(cfg.Limits.MemoryBytes))
}

// execUnderMemoryLimit applies the memory limit and becomes the program at
// path; it returns only on failure. Nothing between the two may allocate: this
// process is a Go program whose data can already be near a small limit, and a
// heap that then has to grow is fatal. So everything the call needs is built
// first, and execve is made directly.
func execUnderMemoryLimit(path string, argv, env []string, limit uint64) error {
	name, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	args, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	vars, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return err
	}
	lim := unix.Rlimit{Cur: limit, Max: limit}
	if err := unix.Setrlimit(unix.RLIMIT_DATA, &lim); err != nil {
		return fmt.Errorf("setrlimit %d: %w", unix.RLIMIT_DATA, err)
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&args[0])), uintptr(unsafe.Pointer(&vars[0])))
	return fmt.Errorf("execve %s: %w", path, errno)
}

func bindReadOnlyDir(src, dst string) error {
	if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return err
	}
	// A bind remount changes only the top mount and would leave mounts below src
	// writable. mount_setattr (Linux 5.12) covers the tree; without it, refuse.
	return unix.MountSetattr(unix.AT_FDCWD, dst, unix.AT_RECURSIVE, &unix.MountAttr{
		Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC,
	})
}

// setRLimits applies hard limits the target cannot raise, all but the memory
// limit, which runInitChild applies itself. RLIMIT_NPROC bounds
// tasks for the whole sandbox: since Linux 5.14 the kernel counts them per user
// namespace and UID, and each run has its own namespace. Older kernels count all
// tasks of the host UID, so there forks fail sooner than Procs, never later.
func setRLimits(l Limits, cpuSec uint64) error {
	if cpuSec == 0 {
		cpuSec = uint64(DefaultTimeout / time.Second)
	}
	for _, r := range []struct {
		res int
		val uint64
	}{
		{unix.RLIMIT_FSIZE, uint64(l.ScratchBytes)},
		{unix.RLIMIT_CPU, cpuSec},
		{unix.RLIMIT_NOFILE, MaxFDCount},
		{unix.RLIMIT_NPROC, uint64(l.Procs)},
	} {
		lim := unix.Rlimit{Cur: r.val, Max: r.val}
		if err := unix.Setrlimit(r.res, &lim); err != nil {
			return fmt.Errorf("setrlimit %d: %w", r.res, err)
		}
	}
	return nil
}

// maskFiles binds an empty read-only file over each named file of the tree.
func maskFiles(newRoot string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	empty := filepath.Join(newRoot, "run", "empty")
	if err := os.WriteFile(empty, nil, 0o400); err != nil {
		return err
	}
	for _, name := range names {
		target := filepath.Join(newRoot, "repo", name)
		if st, err := os.Lstat(target); err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		if err := bindReadOnlyDir(empty, target); err != nil {
			return err
		}
	}
	return nil
}
