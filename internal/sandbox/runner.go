package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// EgressCapability explicitly declares how an external sandboxed binary is
// permitted to egress and which containment/DNS controls apply (SEC-REV-01/03).
type EgressCapability struct {
	Transport          string // "none", "unix-connect", "http-connect-loopback", "provider-https-relay"
	ProxyMechanism     string // "disabled", "unix-socket", "loopback-bridge"
	DNSBehavior        string // "disabled", "proxy-enforced"
	RedirectPolicy     string // "disabled", "validated"
	RequiresProxyProof bool
}

// Validate checks that EgressCapability matches whether an egress socket is attached.
func (c EgressCapability) Validate(hasSocket bool) (EgressCapability, bool, error) {
	if !hasSocket {
		if (c.Transport != "" && c.Transport != "none") ||
			(c.ProxyMechanism != "" && c.ProxyMechanism != "disabled") {
			return EgressCapability{}, false, fmt.Errorf("%w: egress capability declared without EgressSocket", ErrInjection)
		}
		return EgressCapability{
			Transport:      "none",
			ProxyMechanism: "disabled",
			DNSBehavior:    "disabled",
			RedirectPolicy: "disabled",
		}, false, nil
	}
	if c == (EgressCapability{}) {
		return EgressCapability{
			Transport:          "unix-connect",
			ProxyMechanism:     "unix-socket",
			DNSBehavior:        "disabled",
			RedirectPolicy:     "disabled",
			RequiresProxyProof: true,
		}, false, nil
	}
	switch c.Transport {
	case "unix-connect":
		if c.ProxyMechanism != "unix-socket" || (c.DNSBehavior != "disabled" && c.DNSBehavior != "proxy-enforced") || !c.RequiresProxyProof {
			return EgressCapability{}, false, fmt.Errorf("%w: invalid unix-connect capability", ErrInjection)
		}
		return c, false, nil
	case "http-connect-loopback", "provider-https-relay":
		if c.ProxyMechanism != "loopback-bridge" || c.DNSBehavior != "proxy-enforced" ||
			(c.RedirectPolicy != "disabled" && c.RedirectPolicy != "validated") || !c.RequiresProxyProof {
			return EgressCapability{}, false, fmt.Errorf("%w: invalid loopback egress capability", ErrInjection)
		}
		return c, true, nil
	default:
		return EgressCapability{}, false, fmt.Errorf("%w: unsupported egress transport %q", ErrInjection, c.Transport)
	}
}

// ProxyPlaceholder is the fixed flag the sandbox replaces with the URL of its
// loopback bridge, for a scanner that takes its proxy on the command line only.
// The port is chosen inside the sandbox, so nothing outside it can say it.
const ProxyPlaceholder = "@PROXY@"

// Spec describes one isolated execution of a manifest-verified external binary.
type Spec struct {
	CheckID          string // the check this start serves; recorded
	Entry            Entry
	HostPath         string
	Flags            []string // fixed planner-derived flags only; never user free-form
	DataArgs         []string // validated via ValidateDataArg (must not start with '-')
	Env              map[string]string
	InputDir         string // optional read-only bind directory (/input); not with a unix-connect egress
	RepoDir          string // optional read-only noexec repository tree (/repo, M4-S); likewise
	EgressSocket     string // optional host egress Unix socket (/run/egress.sock, M4-S)
	EgressCapability EgressCapability
	Limits           Limits
	Timeout          time.Duration
	HelperBinary     string // path to binary exposing EnterInit (defaults to os.Executable in Linux runner)
	// MaskFiles names regular files at the top of RepoDir that the target sees
	// as empty.
	MaskFiles []string

	canaryPort int // set only for the canary: run the probes instead of a target
}

// Start is what is put on record before a scanner starts. It holds no
// environment names or values.
type Start struct {
	Tool    string
	SHA256  string
	CheckID string
	Args    []string // without the program name
}

// Result is the bounded output of one sandboxed execution.
type Result struct {
	ExitCode   int
	Stdout     []byte
	Stderr     []byte
	Overflowed bool
}

// Runner executes verified external binaries inside the OS sandbox.
type Runner struct {
	// Record makes a Start durable. Without it, or if it fails, nothing starts.
	Record func(Start) error
	// Canary holds the proof of containment shared by the scanners of one run.
	// Nil proves it again before every scanner.
	Canary *Canary
	// ids reports the real and effective UID; nil uses the process's own.
	ids func() (ruid, euid int)
}

// Run verifies the manifest entry, binary SHA-256/ownership, arguments, and limits,
// then runs the binary inside the platform sandbox. Non-Linux hosts fail closed.
// Root is refused: namespace UID 0 would map to host root, and the kernel exempts
// host root from the process limit.
func (r Runner) Run(ctx context.Context, spec Spec) (Result, error) {
	ruid, euid := os.Getuid(), os.Geteuid()
	if r.ids != nil {
		ruid, euid = r.ids()
	}
	if ruid == 0 || euid == 0 {
		return Result{}, ErrRoot
	}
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
		if d == ProxyPlaceholder {
			return Result{}, fmt.Errorf("%w: a data argument is the proxy placeholder", ErrInjection)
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

	if spec.RepoDir != "" {
		cleanRepo := filepath.Clean(spec.RepoDir)
		if !filepath.IsAbs(cleanRepo) || cleanRepo != spec.RepoDir {
			return Result{}, fmt.Errorf("%w: repo_dir must be clean absolute path", ErrTampered)
		}
		if err := checkNoSymlinks(cleanRepo, true); err != nil {
			return Result{}, err
		}
	}
	for _, name := range spec.MaskFiles {
		if spec.RepoDir == "" || name != filepath.Base(name) || name == "." || name == ".." {
			return Result{}, fmt.Errorf("%w: invalid masked file name", ErrInjection)
		}
		if err := checkNoSymlinks(filepath.Join(spec.RepoDir, name), false); err != nil {
			return Result{}, err
		}
	}
	_, loopBridge, err := spec.EgressCapability.Validate(spec.EgressSocket != "")
	if err != nil {
		return Result{}, err
	}
	if !loopBridge && slices.Contains(spec.Flags, ProxyPlaceholder) {
		return Result{}, fmt.Errorf("%w: a proxy argument without a loopback bridge", ErrInjection)
	}
	if spec.EgressSocket != "" && !loopBridge && (spec.InputDir != "" || spec.RepoDir != "") {
		// Such a target may use UNIX sockets, and one in the directory, now or
		// later, would lead past the proxy.
		return Result{}, fmt.Errorf("%w: a directory cannot be combined with direct use of the egress socket", ErrInjection)
	}
	if spec.EgressSocket != "" {
		cleanSock := filepath.Clean(spec.EgressSocket)
		if !filepath.IsAbs(cleanSock) || cleanSock != spec.EgressSocket {
			return Result{}, fmt.Errorf("%w: egress_socket must be clean absolute path", ErrTampered)
		}
		if err := checkSafeSocket(cleanSock); err != nil {
			return Result{}, err
		}
		env = append(env, "SANDBOX_EGRESS_SOCKET=/run/egress.sock")
	}

	binFile, err := VerifyBinary(spec.Entry, spec.HostPath)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = binFile.Close() }()

	if ctx == nil {
		ctx = context.Background()
	}
	canary := r.Canary
	if canary == nil {
		canary = &Canary{}
	}
	if err := canary.check(ctx, spec.HelperBinary); err != nil {
		return Result{}, err
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// On record first: what cannot be written down does not start.
	if r.Record == nil {
		return Result{}, ErrUnrecorded
	}
	if err := r.Record(Start{Tool: spec.Entry.Name, SHA256: spec.Entry.SHA256, CheckID: spec.CheckID,
		Args: slices.Clone(argv[1:])}); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrUnrecorded, err)
	}

	return runSandboxed(rctx, spec, binFile, argv, env, limits)
}

func checkAncestorSymlinks(p string) (os.FileInfo, error) {
	for cur := p; ; {
		st, err := os.Lstat(cur)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrTampered, cur, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink not allowed at %s", ErrTampered, cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	st, err := os.Lstat(p)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTampered, err)
	}
	return st, nil
}

func checkNoSymlinks(p string, wantDir bool) error {
	st, err := checkAncestorSymlinks(p)
	if err != nil {
		return err
	}
	if wantDir && !st.IsDir() {
		return fmt.Errorf("%w: expected directory %s", ErrTampered, p)
	}
	if !wantDir && !st.Mode().IsRegular() {
		return fmt.Errorf("%w: expected regular file %s", ErrTampered, p)
	}
	return nil
}

func checkSafeSocket(p string) error {
	st, err := checkAncestorSymlinks(p)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: unsafe egress socket %s", ErrTampered, p)
	}
	return nil
}
