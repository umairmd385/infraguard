//go:build unix

package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/output"
)

const (
	deadline = 10 * time.Minute // when the caller sets none
	maxLine  = 64 << 10         // of stderr held before it is written out
)

// run runs one embedded script with bash in a private temporary directory. With
// a nil stdout the script's output is discarded and the file it was told to
// write is returned.
func run(ctx context.Context, o Options, script []byte, tools, set []string, stdout io.Writer) ([]byte, error) {
	env := append(environ(o), set...)
	search := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			search = v // the last one wins, as in the child
		}
	}
	bash, err := lookPath(search, "bash")
	if err != nil {
		return nil, err
	}
	for _, t := range tools {
		if _, err := lookPath(search, t); err != nil {
			return nil, err
		}
	}

	dir, err := os.MkdirTemp("", "infraguard-scan-") // mode 0700
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFailed, err)
	}
	defer remove(dir, o.Stderr)
	if err := os.WriteFile(filepath.Join(dir, "collector.sh"), script, 0o600); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFailed, err)
	}

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, deadline)
		defer cancel()
	}
	// The arguments are fixed: what the user chose travels in the environment.
	cmd := exec.CommandContext(ctx, bash, "--noprofile", "--norc", "./collector.sh", "snapshot.json")
	cmd.Dir, cmd.Env, cmd.Stdout = dir, env, stdout
	var warnings *lines
	if o.Stderr != nil {
		warnings = &lines{w: o.Stderr}
		cmd.Stderr = warnings
	}
	// A new session is also a new process group, so that cancelling kills
	// kubectl and aws too. With no terminal, a tool that wants to prompt fails
	// at once instead of being stopped as a background job until the deadline.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	kill := func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Cancel = kill
	cmd.WaitDelay = time.Second // for a stray process still holding a pipe

	err = cmd.Run()
	if warnings != nil {
		warnings.flush()
	}
	// However the script ended, nothing it started may stay behind. An error
	// here is ESRCH (nothing left) or a process that can no longer be signalled.
	if cmd.Process != nil {
		_ = kill()
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrFailed, ctx.Err())
	}
	// ErrWaitDelay alone means the script succeeded.
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return nil, fmt.Errorf("%w: %w", ErrFailed, err)
	}
	if stdout != nil {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(dir, "snapshot.json"))
	if err != nil {
		return nil, fmt.Errorf("%w: the collector wrote no snapshot", ErrFailed)
	}
	defer f.Close()
	// One byte over the limit is enough for the parser to refuse it.
	raw, err := io.ReadAll(io.LimitReader(f, infra.MaxSnapshot+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFailed, err)
	}
	return raw, nil
}

// remove deletes the temporary directory, which may hold a snapshot. A process
// that is still dying can make the first try fail.
func remove(dir string, warnings io.Writer) {
	err := os.RemoveAll(dir)
	for try := 0; err != nil && try < 3; try++ {
		time.Sleep(100 * time.Millisecond)
		err = os.RemoveAll(dir)
	}
	if err != nil && warnings != nil {
		fmt.Fprintln(warnings, output.Clean(fmt.Sprintf("WARNING: temporary directory %s not removed, delete it yourself: %v", dir, err)))
	}
}

// lookPath searches the given PATH, not this process's.
func lookPath(search, name string) (string, error) {
	for _, dir := range filepath.SplitList(search) {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: %s is not on PATH", ErrMissingTool, name)
}

// lines passes text on a line at a time, so that a name read from a cluster or
// account cannot drive the terminal.
type lines struct {
	w   io.Writer
	buf []byte
}

func (l *lines) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	for {
		line, rest, ok := bytes.Cut(l.buf, []byte("\n"))
		if !ok {
			break
		}
		l.emit(line)
		l.buf = rest
	}
	if len(l.buf) > maxLine {
		l.flush()
	}
	return len(p), nil
}

func (l *lines) flush() {
	if len(l.buf) > 0 {
		l.emit(l.buf)
		l.buf = nil
	}
}

// emit ignores a failed write: a warning that cannot be shown must not stop the
// collector, and the snapshot records what was not read.
func (l *lines) emit(line []byte) { fmt.Fprintln(l.w, output.Clean(string(line))) }
