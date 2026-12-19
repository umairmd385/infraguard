package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Spec describes one isolated execution of a manifest-verified external binary.
type Spec struct {
	Entry        Entry
	HostPath     string
	Flags        []string // fixed planner-derived flags only; never user free-form
	DataArgs     []string // validated via ValidateDataArg (must not start with '-')
	Env          map[string]string
	InputDir     string // optional read-only bind directory
	Limits       Limits
	Timeout      time.Duration
	HelperBinary string // path to binary exposing EnterInit (defaults to os.Executable in Linux runner)
}

// Result is the bounded output of one sandboxed execution.
type Result struct {
	ExitCode   int
	Stdout     []byte
	Stderr     []byte
	Overflowed bool
}

// Runner executes verified external binaries inside the OS sandbox.
type Runner struct{}

// Run verifies the manifest entry, binary SHA-256/ownership, arguments, and limits,
// then runs the binary inside the platform sandbox. Non-Linux hosts fail closed.
func (Runner) Run(ctx context.Context, spec Spec) (Result, error) {
	if err := validateEntry(spec.Entry); err != nil {
		return Result{}, err
	}
	limits, err := normalizeLimits(spec.Limits)
	if err != nil {
		return Result{}, err
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		return Result{}, fmt.Errorf("%w: timeout %s exceeds %s", ErrManifest, timeout, MaxTimeout)
	}
	env, err := ConstructEnv(spec.Env)
	if err != nil {
		return Result{}, err
	}
	argv := make([]string, 0, 1+len(spec.Flags)+len(spec.DataArgs))
	argv = append(argv, spec.Entry.Name)
	for _, fl := range spec.Flags {
		if fl == "" || strings.ContainsAny(fl, "\x00\r\n") {
			return Result{}, fmt.Errorf("%w: invalid fixed flag", ErrInjection)
		}
		argv = append(argv, fl)
	}
	for _, d := range spec.DataArgs {
		if err := ValidateDataArg(d); err != nil {
			return Result{}, err
		}
		argv = append(argv, d)
	}
	if spec.InputDir != "" {
		cleanInput := filepath.Clean(spec.InputDir)
		if !filepath.IsAbs(cleanInput) || cleanInput != spec.InputDir {
			return Result{}, fmt.Errorf("%w: input_dir must be clean absolute path", ErrTampered)
		}
		if err := checkNoSymlinks(cleanInput, true); err != nil {
			return Result{}, err
		}
	}

	binFile, err := VerifyBinary(spec.Entry, spec.HostPath)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = binFile.Close() }()

	if ctx == nil {
		ctx = context.Background()
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return runSandboxed(rctx, spec, binFile, argv, env, limits)
}

func checkNoSymlinks(p string, wantDir bool) error {
	for cur := p; ; {
		st, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrTampered, cur, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink not allowed at %s", ErrTampered, cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	st, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTampered, err)
	}
	if wantDir && !st.IsDir() {
		return fmt.Errorf("%w: expected directory %s", ErrTampered, p)
	}
	if !wantDir && !st.Mode().IsRegular() {
		return fmt.Errorf("%w: expected regular file %s", ErrTampered, p)
	}
	return nil
}
