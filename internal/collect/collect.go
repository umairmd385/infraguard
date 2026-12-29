// Package collect runs the collector scripts built into the binary, for `scan`.
// It is the only package that may start another program (ADR-0015): bash, with
// an embedded script and fixed arguments. Those programs open their own
// connections with the user's credentials, outside netguard.
package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/scan"
	infrascripts "github.com/umairmd385/infraguard/scripts/infra"
)

var (
	// ErrUnsupported means this platform cannot run the collectors.
	ErrUnsupported = errors.New("collect: live collection is not supported on this platform")
	// ErrMissingTool means a program the collector needs is not on PATH.
	ErrMissingTool = errors.New("collect: required program not found")
	// ErrFailed means the collector ran, or was stopped, without a result.
	ErrFailed = errors.New("collect: collection failed")
)

// Options is what the caller knows; the package reads no environment itself.
type Options struct {
	// Environ is the user's environment, as KEY=VALUE.
	Environ []string
	// Dir is the user's working directory, which relative paths in Environ are
	// resolved against. The collectors do not run in it.
	Dir string
	// KubeContext is the kubectl context to read; Target the name to file a
	// cluster or host under.
	KubeContext, Target, Account string
	// Stderr receives the collectors' warnings, cleaned.
	Stderr io.Writer
}

var collectors = map[scan.Kind]struct {
	script string
	tools  []string
}{
	scan.K8s:  {"collect-k8s.sh", []string{"python3", "kubectl"}},
	scan.AWS:  {"collect-aws.sh", []string{"python3", "aws"}},
	scan.Host: {"collect-snapshots.sh", []string{"python3"}},
}

// Script returns the collector that Snapshot runs for k.
func Script(k scan.Kind) ([]byte, error) {
	c, ok := collectors[k]
	if !ok {
		return nil, fmt.Errorf("collect: unknown kind %q", k)
	}
	return infrascripts.Collectors.ReadFile(c.script)
}

// Snapshot runs the collector for k and returns the snapshot it wrote.
func Snapshot(ctx context.Context, k scan.Kind, o Options) ([]byte, error) {
	// Require explicit targets even when a future caller bypasses the CLI gate.
	if k == scan.K8s && (o.KubeContext == "" || strings.HasPrefix(o.KubeContext, "-")) ||
		k == scan.AWS && (len(o.Account) != 12 || strings.Trim(o.Account, "0123456789") != "") ||
		k == scan.Host && o.Target == "" {
		return nil, fmt.Errorf("%w: an explicit target is required", ErrFailed)
	}
	script, err := Script(k)
	if err != nil {
		return nil, err
	}
	var set []string
	add := func(name, value string) {
		if value != "" {
			set = append(set, name+"="+value)
		}
	}
	switch k {
	case scan.K8s:
		add("INFRAGUARD_CLUSTER", o.Target)
		add("INFRAGUARD_KUBE_CONTEXT", o.KubeContext)
	case scan.AWS:
		add("INFRAGUARD_ACCOUNT", o.Account)
	case scan.Host:
		add("INFRAGUARD_HOST", o.Target)
	}
	return run(ctx, o, script, collectors[k].tools, set, nil)
}

// Deadline is how long one script may run when the caller sets no time limit.
const Deadline = 10 * time.Minute

// KubeContext returns kubectl's current context.
func KubeContext(ctx context.Context, o Options) (string, error) {
	script, err := infrascripts.Collectors.ReadFile("kube-context.sh")
	if err != nil {
		return "", err
	}
	var out strings.Builder
	if _, err := run(ctx, o, script, []string{"kubectl"}, nil, &out); err != nil {
		return "", err
	}
	name := strings.TrimRight(out.String(), "\r\n")
	if name == "" {
		return "", fmt.Errorf("%w: kubectl named no current context", ErrFailed)
	}
	return name, nil
}

// Variables that make a shell or Python load other code (ADR-0015).
var codeLoading = []string{"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"}

// environ is the child's environment. It is never nil, which os/exec would take
// to mean "inherit everything".
func environ(o Options) []string {
	env := []string{}
	for _, kv := range o.Environ {
		name, value, ok := strings.Cut(kv, "=")
		switch {
		case !ok, slices.Contains(codeLoading, name), strings.HasPrefix(name, "LD_"), strings.HasPrefix(name, "DYLD_"),
			// Exported functions; the second spelling is macOS's bash 3.2.
			strings.HasPrefix(name, "BASH_FUNC_"), strings.HasPrefix(name, "__BASH_FUNC<"),
			// The collectors' own switches are set by this package only.
			strings.HasPrefix(name, "INFRAGUARD_") && name != "INFRAGUARD_AWS_REGIONS":
			continue
		case name == "PATH":
			// The child would resolve a relative or empty entry against its
			// temporary directory, whose siblings others may be able to create.
			entries := slices.DeleteFunc(filepath.SplitList(value), func(p string) bool { return !filepath.IsAbs(p) })
			value = strings.Join(entries, string(filepath.ListSeparator))
		case name == "KUBECONFIG":
			paths := filepath.SplitList(value)
			for i, p := range paths {
				paths[i] = absolute(o.Dir, p)
			}
			value = strings.Join(paths, string(filepath.ListSeparator))
		case name == "AWS_CONFIG_FILE" || name == "AWS_SHARED_CREDENTIALS_FILE":
			// The AWS tools expand ~ and variables themselves.
			if !strings.HasPrefix(value, "~") && !strings.HasPrefix(value, "$") {
				value = absolute(o.Dir, value)
			}
		}
		env = append(env, name+"="+value)
	}
	return env
}

// absolute resolves p against the user's directory, since the child runs elsewhere.
func absolute(dir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	full, err := filepath.Abs(filepath.Join(dir, p))
	if err != nil {
		return p
	}
	return full
}
