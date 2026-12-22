//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/netguard"
)

// probeUnreachable fails if the host's listener can be connected to.
func probeUnreachable(port int) error {
	if netguard.CanaryReaches(port) {
		return errors.New("the host network is reachable")
	}
	return nil
}

// probeReadOnly fails unless dir refuses both a new file and a write to one.
func probeReadOnly(dir string) error {
	for path, flags := range map[string]int{
		filepath.Join(dir, canaryFile): unix.O_WRONLY,
		filepath.Join(dir, "created"):  unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL,
	} {
		fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0o600)
		if err == nil {
			_ = unix.Close(fd)
			return fmt.Errorf("%s is writable", path)
		}
		if !errors.Is(err, unix.EROFS) && !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

// runCanaryProbes runs inside the finished sandbox, in place of a target. The
// network is probed before the syscall filter, so that it is the namespace that
// is tested, and again after it.
func runCanaryProbes(port int) error {
	if err := probeUnreachable(port); err != nil {
		return err
	}
	if err := dropPrivileges(nil); err != nil {
		return err
	}
	for _, check := range []error{probeUnreachable(port), probeReadOnly("/input"), probeReadOnly("/repo")} {
		if check != nil {
			return check
		}
	}
	_, err := fmt.Fprintln(os.Stdout, "canary-ok")
	return err
}

// proveContainment runs the probes in a sandbox built as a scanner's is.
func proveContainment(ctx context.Context, helper string) error {
	port, closeFn, err := netguard.CanaryListener()
	if err != nil {
		return err
	}
	defer closeFn()
	if probeUnreachable(port) == nil {
		return errors.New("canary listener is not reachable from the host, so it proves nothing")
	}
	tmp, err := os.MkdirTemp("", "ig-canary-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	dir, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, canaryFile), []byte("canary"), 0o600); err != nil {
		return err
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer func() { _ = devNull.Close() }()
	limits, err := normalizeLimits(Limits{})
	if err != nil {
		return err
	}
	res, err := runSandboxed(ctx, Spec{InputDir: dir, RepoDir: dir, HelperBinary: helper, canaryPort: port},
		devNull, []string{"canary"}, nil, limits)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 || string(res.Stdout) != "canary-ok\n" {
		return fmt.Errorf("probe exit %d: %s", res.ExitCode, res.Stderr)
	}
	return nil
}
