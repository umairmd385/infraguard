//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Securebits (linux/securebits.h): UID 0 gets no capabilities on exec or
// setuid, ambient capabilities cannot be raised, and all of it is locked.
const lockedSecurebits = 1<<0 | 1<<1 | // NOROOT
	1<<2 | 1<<3 | // NO_SETUID_FIXUP
	1<<5 | // KEEP_CAPS stays off, locked
	1<<6 | 1<<7 // NO_CAP_AMBIENT_RAISE

const newNamespaceFlags = unix.CLONE_NEWNS | unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET |
	unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP

// deniedSyscalls fail with EPERM in the sandbox: changing mounts or namespaces,
// reaching into other processes, and kernel interfaces no scanner needs.
var deniedSyscalls = []uint32{
	unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT, unix.SYS_SETNS,
	unix.SYS_OPEN_TREE, unix.SYS_OPEN_TREE_ATTR, unix.SYS_MOVE_MOUNT, unix.SYS_MOUNT_SETATTR,
	unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK,
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD,
	unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD, unix.SYS_OPEN_BY_HANDLE_AT,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
	unix.SYS_KEXEC_LOAD, unix.SYS_REBOOT, unix.SYS_SWAPON, unix.SYS_SWAPOFF,
}

// dropPrivileges irreversibly removes every capability from the calling thread
// and installs the syscall filter on the whole process, which may then create
// sockets of the given families only. The caller must hold
// runtime.LockOSThread and start the target from the same thread, after
// PR_SET_NO_NEW_PRIVS and all mount and network setup.
func dropPrivileges(families []uint32) error {
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, lockedSecurebits, 0, 0, 0); err != nil {
		return fmt.Errorf("lock securebits: %w", err)
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	// Ask the kernel where the list ends: it may know newer capabilities than x/sys.
	for c := uintptr(0); ; c++ {
		if _, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, c, 0, 0, 0); err != nil {
			if errors.Is(err, unix.EINVAL) && c > 0 {
				break
			}
			return fmt.Errorf("read bounding capability %d: %w", c, err)
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0); err != nil {
			return fmt.Errorf("drop bounding capability %d: %w", c, err)
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var none [2]unix.CapUserData
	if err := unix.Capset(&hdr, &none[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return installSeccomp(families, unix.SECCOMP_FILTER_FLAG_TSYNC)
}

// installSeccomp filters the calling thread and what it starts, and with TSYNC
// every other thread too. Filters add up: a later one can only take away.
func installSeccomp(families []uint32, flags uintptr) error {
	filter, err := seccompFilter(runtime.GOARCH, families)
	if err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// TSYNC also covers the bridge helper's other threads. It reports a thread
	// that could not be synchronized as a positive return value.
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		flags, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("install seccomp filter: %w", errno)
	}
	if tid != 0 {
		return fmt.Errorf("install seccomp filter: thread %d not synchronized", tid)
	}
	return nil
}

func seccompFilter(goarch string, families []uint32) ([]unix.SockFilter, error) {
	const (
		offNr, offArch, offArg0 = 0, 4, 16 // struct seccomp_data, little endian

		load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		jset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K

		deny  = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		nosys = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
		noaf  = unix.SECCOMP_RET_ERRNO | uint32(unix.EAFNOSUPPORT)
	)
	var arch uint32
	switch goarch {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, fmt.Errorf("no seccomp filter for %s", goarch)
	}
	f := []unix.SockFilter{
		{Code: load, K: offArch},
		{Code: jeq, Jt: 1, K: arch},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS}, // 32-bit syscall ABI
		{Code: load, K: offNr},
		{Code: jge, Jf: 1, K: 0x40000000}, // x32 syscall ABI; unused range elsewhere
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
	}
	for _, nr := range deniedSyscalls {
		f = append(f, unix.SockFilter{Code: jeq, Jf: 1, K: nr}, unix.SockFilter{Code: ret, K: deny})
	}
	// clone3 passes its flags in memory a filter cannot read. ENOSYS makes libc
	// fall back to clone.
	f = append(f, unix.SockFilter{Code: jeq, Jf: 1, K: unix.SYS_CLONE3}, unix.SockFilter{Code: ret, K: nosys})
	for _, c := range []struct{ nr, flags uint32 }{
		{unix.SYS_CLONE, newNamespaceFlags},
		{unix.SYS_UNSHARE, newNamespaceFlags | unix.CLONE_NEWTIME}, // in clone this bit is part of the exit signal
	} {
		f = append(f,
			unix.SockFilter{Code: jeq, Jf: 4, K: c.nr},
			unix.SockFilter{Code: load, K: offArg0},
			unix.SockFilter{Code: jset, Jf: 1, K: c.flags},
			unix.SockFilter{Code: ret, K: deny},
			unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW},
		)
	}
	// The kernel, too, reads the family as 32 bits. socketpair is included: a
	// datagram pair can be connected again, to any path.
	for _, nr := range []uint32{unix.SYS_SOCKET, unix.SYS_SOCKETPAIR} {
		f = append(f,
			unix.SockFilter{Code: jeq, Jf: uint8(2*len(families) + 2), K: nr},
			unix.SockFilter{Code: load, K: offArg0},
		)
		for _, family := range families {
			f = append(f, unix.SockFilter{Code: jeq, Jf: 1, K: family}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
		}
		f = append(f, unix.SockFilter{Code: ret, K: noaf})
	}
	return append(f, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW}), nil
}

// limitCPUs narrows the target's CPU affinity to a quarter of its task limit.
// Runtimes size thread pools by visible CPUs and would otherwise hit
// RLIMIT_NPROC on large hosts. It is a compatibility aid, not a control, so
// failure is ignored.
func limitCPUs(procs int) {
	var have, want unix.CPUSet
	if unix.SchedGetaffinity(0, &have) != nil {
		return
	}
	for cpu, left := 0, max(1, procs/4); cpu < len(have)*int(unsafe.Sizeof(have[0]))*8 && left > 0; cpu++ {
		if have.IsSet(cpu) {
			want.Set(cpu)
			left--
		}
	}
	_ = unix.SchedSetaffinity(0, &want)
}
