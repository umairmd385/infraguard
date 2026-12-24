package sandbox

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Fixed and configurable bounds from docs/design/RESOURCE-LIMITS.md (M3+).
const (
	MaxStdoutBytes int64 = 32 << 20 // 32 MiB fixed
	MaxStderrBytes int64 = 1 << 20  // 1 MiB fixed

	DefaultScratchBytes int64 = 256 << 20 // 256 MiB
	MaxScratchBytes     int64 = 1 << 30   // 1 GiB

	DefaultMemoryBytes int64 = 512 << 20 // 512 MiB
	MaxMemoryBytes     int64 = 2 << 30   // 2 GiB

	DefaultProcs = 64
	MaxProcs     = 256

	DefaultTimeout = 30 * time.Second
	MaxTimeout     = 120 * time.Second
	MaxFDCount     = 32
)

// Limits bounds one sandboxed scanner invocation. Zero values use defaults.
type Limits struct {
	StdoutBytes  int64
	StderrBytes  int64
	ScratchBytes int64
	MemoryBytes  int64
	Procs        int // concurrent tasks: every thread counts, not only processes
}

func normalizeLimits(l Limits) (Limits, error) {
	if l.StdoutBytes == 0 {
		l.StdoutBytes = MaxStdoutBytes
	}
	if l.StderrBytes == 0 {
		l.StderrBytes = MaxStderrBytes
	}
	if l.ScratchBytes == 0 {
		l.ScratchBytes = DefaultScratchBytes
	}
	if l.MemoryBytes == 0 {
		l.MemoryBytes = DefaultMemoryBytes
	}
	if l.Procs == 0 {
		l.Procs = DefaultProcs
	}
	switch {
	case l.StdoutBytes < 0 || l.StdoutBytes > MaxStdoutBytes:
		return Limits{}, fmt.Errorf("%w: stdout limit %d outside 1..%d", ErrManifest, l.StdoutBytes, MaxStdoutBytes)
	case l.StderrBytes < 0 || l.StderrBytes > MaxStderrBytes:
		return Limits{}, fmt.Errorf("%w: stderr limit %d outside 1..%d", ErrManifest, l.StderrBytes, MaxStderrBytes)
	case l.ScratchBytes < 0 || l.ScratchBytes > MaxScratchBytes:
		return Limits{}, fmt.Errorf("%w: scratch limit %d outside 1..%d", ErrManifest, l.ScratchBytes, MaxScratchBytes)
	case l.MemoryBytes < 0 || l.MemoryBytes > MaxMemoryBytes:
		return Limits{}, fmt.Errorf("%w: memory limit %d outside 1..%d", ErrManifest, l.MemoryBytes, MaxMemoryBytes)
	case l.Procs < 0 || l.Procs > MaxProcs:
		return Limits{}, fmt.Errorf("%w: process limit %d outside 1..%d", ErrManifest, l.Procs, MaxProcs)
	}
	return l, nil
}

// ConstructEnv builds a scrubbed child environment with empty proxy/loader vars.
// Only explicit allowlisted non-secret keys may be added.
func ConstructEnv(extra map[string]string) ([]string, error) {
	denied := []string{"GODEBUG", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
		"LD_PRELOAD", "LD_LIBRARY_PATH", "HOME", "TMPDIR", "PATH", "LC_ALL"}
	out := []string{
		"HOME=/scratch",
		"TMPDIR=/scratch",
		"PATH=/bin",
		"LC_ALL=C",
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		up := strings.ToUpper(strings.TrimSpace(k))
		if up == "" || slices.Contains(denied, up) || strings.HasPrefix(up, "LD_") || strings.HasPrefix(up, "INFRAGUARD_") {
			return nil, fmt.Errorf("%w: disallowed environment key %q", ErrInjection, k)
		}
		v := extra[k]
		if strings.ContainsAny(k+v, "\x00\r\n") || strings.Contains(k, "=") {
			return nil, fmt.Errorf("%w: invalid environment variable %q", ErrInjection, k)
		}
		out = append(out, k+"="+v)
	}
	return out, nil
}

// boundedWriter captures up to limit bytes and triggers onOverflow immediately if exceeded.
type boundedWriter struct {
	mu         sync.Mutex
	limit      int64
	buf        bytes.Buffer
	overflowed bool
	onOverflow func()
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.overflowed {
		return 0, ErrOutputLimit
	}
	rem := w.limit - int64(w.buf.Len())
	if int64(len(p)) > rem {
		w.overflowed = true
		if w.onOverflow != nil {
			w.onOverflow()
		}
		return 0, ErrOutputLimit
	}
	return w.buf.Write(p)
}

func (w *boundedWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.buf.Bytes())
}

func (w *boundedWriter) Overflowed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.overflowed
}
