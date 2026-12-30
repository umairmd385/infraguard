package authz

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/umairmd385/infraguard/internal/clusterbind"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/safefile"
)

// Causes of cancellation, available from context.Cause.
var (
	ErrExpired   = errors.New("authorization expired")
	ErrChanged   = errors.New("an authorization file changed or became unreadable")
	ErrClock     = errors.New("clock anomaly")
	ErrCancelled = errors.New("run cancelled")
	ErrInternal  = errors.New("authorization watcher failed")
	errNoRun     = errors.New("no authorized run")
)

const (
	interval = time.Second
	maxDrift = 5 * time.Second
)

// Clock supplies wall time, monotonic time and timers.
type Clock interface {
	Wall() time.Time
	Mono() time.Duration
	After(time.Duration) <-chan time.Time
}

type systemClock struct{ origin time.Time }

// SystemClock is the host clock. Its monotonic reading does not advance during
// suspend, so a suspended run is cancelled as a clock anomaly.
func SystemClock() Clock { return systemClock{time.Now()} }

// Wall strips the monotonic reading so that clock changes are visible.
func (systemClock) Wall() time.Time                        { return time.Now().Round(0) }
func (c systemClock) Mono() time.Duration                  { return time.Since(c.origin) }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Run is the one lifecycle of an authorization: what was read, the clock it was
// judged by, and the context every operation must derive from. Once ended it
// permits nothing and cannot be restarted; open a new one. The zero value is
// an ended run.
//
// Use it only as the *Run that Open returns. Copying the value does not create
// another authorization: a copy shares the same content, context and lock, so
// ending either ends both.
type Run struct {
	s      *snapshot
	clock  Clock
	ctx    context.Context
	cancel context.CancelCauseFunc
	stop   context.CancelFunc
	lock   chan struct{} // a lock whose waiters can give up on cancellation
}

// Open loads the configuration at path, establishes what it permits and checks
// that this is still true when it returns. Success describes that moment only.
// The returned run must be cancelled when no longer needed.
func Open(parent context.Context, path string, clock Clock) (*Run, error) {
	wall0, mono0 := clock.Wall(), clock.Mono()
	c, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	afterRead("config")
	s, err := authorize(c, wall0)
	if err != nil {
		return nil, err
	}
	s.mono0 = mono0

	ctx, cancel := context.WithCancelCause(parent)
	r := &Run{s: s, clock: clock, ctx: ctx, cancel: cancel, stop: func() {}, lock: make(chan struct{}, 1)}
	if left, ok := r.remaining(); ok {
		// A timer of its own interrupts work even if no check is running.
		r.ctx, r.stop = context.WithDeadlineCause(ctx, time.Now().Add(left), ErrExpired)
	}
	// Reading takes time: nothing may have expired or changed meanwhile.
	if err := r.Check(); err != nil {
		r.end(err)
		return nil, refuse("authorization", "not valid at the end of checking: "+err.Error())
	}
	return r, nil
}

func (r *Run) opened() bool { return r != nil && r.s.valid() }

// live is true while the run has not been cancelled or expired. It does not
// re-read files: call Check before an operation.
func (r *Run) live() bool { return r.opened() && r.ctx.Err() == nil }

// remaining is the time left on the monotonic clock.
func (r *Run) remaining() (time.Duration, bool) {
	s := r.s
	if s.notAfter.IsZero() {
		return 0, false
	}
	return s.notAfter.Sub(s.wall0) - (r.clock.Mono() - s.mono0), true
}

// Context is cancelled, with a cause, when the run ends.
func (r *Run) Context() context.Context {
	if !r.opened() {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(errNoRun)
		return ctx
	}
	return r.ctx
}

// Cancel ends the run. It never waits for a check in progress.
func (r *Run) Cancel() {
	if r.opened() {
		r.end(ErrCancelled)
	}
}

func (r *Run) end(cause error) {
	r.cancel(cause)
	r.stop()
}

// Check must succeed before each operation, and again before its result is
// used: results arriving after a failure are discarded by the caller.
func (r *Run) Check() error {
	if !r.opened() {
		return errNoRun
	}
	if r.ctx.Err() != nil {
		return context.Cause(r.ctx)
	}
	select {
	case r.lock <- struct{}{}:
	case <-r.ctx.Done():
		return context.Cause(r.ctx)
	}
	defer func() { <-r.lock }()
	if r.ctx.Err() == nil {
		if err := r.evaluate(); err != nil {
			r.end(err) // the first cause is kept
		}
	}
	if r.ctx.Err() != nil {
		return context.Cause(r.ctx)
	}
	return nil
}

// judge tests expiry and the clock.
func (r *Run) judge() error {
	s := r.s
	wall, mono := r.clock.Wall(), r.clock.Mono()
	if left, ok := r.remaining(); ok && left <= 0 {
		return ErrExpired
	}
	drift := wall.Sub(s.wall0) - (mono - s.mono0)
	if drift > maxDrift || drift < -maxDrift {
		return ErrClock
	}
	if !s.notAfter.IsZero() {
		if !wall.Before(s.notAfter) {
			return ErrExpired
		}
		if wall.Before(s.notBefore.Add(-maxDrift)) {
			return ErrClock
		}
	}
	return nil
}

func (r *Run) evaluate() error {
	if err := r.judge(); err != nil {
		return err
	}
	afterRead("recheck")
	for _, f := range r.s.files {
		if r.ctx.Err() != nil {
			return nil // Check reports the cause already set
		}
		read := safefile.Read
		if f.secret {
			read = safefile.ReadSecret
		}
		data, err := read(f.path, f.max)
		if err != nil || digest(data) != f.digest {
			return ErrChanged
		}
	}
	// Reading takes time, so expiry and the clock are judged again.
	return r.judge()
}

// Watch checks every second, and at the expiry instant, until the run ends. It
// is meant to run in its own goroutine. The interval is how often a check
// starts, not a bound on how soon a change is noticed.
func (r *Run) Watch() {
	if !r.opened() {
		return
	}
	defer func() {
		if recover() != nil {
			r.end(ErrInternal)
		}
	}()
	for r.ctx.Err() == nil {
		wait := interval
		if left, ok := r.remaining(); ok && left < wait {
			wait = max(left, 0)
		}
		select {
		case <-r.ctx.Done():
			return
		case <-r.clock.After(wait):
			_ = r.Check()
		}
	}
}

// get returns the content for read-only accessors; empty for the zero value.
func (r *Run) get() *snapshot {
	if !r.opened() {
		return &snapshot{}
	}
	return r.s
}

// Records of what was authorized. They remain readable after the run ends and
// grant nothing.

// RunID identifies this run.
func (r *Run) RunID() string { return r.get().runID }

// Activity is the authorized activity.
func (r *Run) Activity() string { return r.get().activity }

// Network is the authorized network.
func (r *Run) Network() string { return r.get().network }

// GrantID is empty when no grant is needed.
func (r *Run) GrantID() string { return r.get().grantID }

// Activities lists the grant activities this run uses.
func (r *Run) Activities() []string { return slices.Clone(r.get().activities) }

// Modules lists the selected modules.
func (r *Run) Modules() []string { return slices.Clone(r.get().modules) }

// Providers lists the consented passive providers (M3).
func (r *Run) Providers() []string { return slices.Clone(r.get().settings.Passive.Providers) }

// Repositories lists authorized offline repository paths (M4).
func (r *Run) Repositories() []string {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.repositories)
}

// Accounts lists authorized AWS account IDs (M7).
func (r *Run) Accounts() []string {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.accounts)
}

// Clusters lists authorized Kubernetes cluster names (M8).
func (r *Run) Clusters() []string {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.clusters)
}

// KubernetesBinding returns a grant-pinned connection containing a secret.
// Callers must never log or serialize it.
func (r *Run) KubernetesBinding() (clusterbind.Binding, bool) {
	if r.Check() != nil || r.s.clusterBinding == nil {
		return clusterbind.Binding{}, false
	}
	return *r.s.clusterBinding, true
}

// AWSBinding returns a grant-pinned account connection containing secret keys.
// Callers must never log or serialize it.
func (r *Run) AWSBinding() (clusterbind.AWSBinding, bool) {
	if r.Check() != nil || r.s.awsBinding == nil {
		return clusterbind.AWSBinding{}, false
	}
	b := *r.s.awsBinding
	b.Regions = slices.Clone(b.Regions)
	return b, true
}

// EncryptionKey is the key this run encrypts its raw files with, if it has one.
// Callers must never log or serialize it.
func (r *Run) EncryptionKey() ([]byte, bool) {
	if r.Check() != nil || r.s.encryptionKey == nil {
		return nil, false
	}
	return slices.Clone(r.s.encryptionKey), true
}

// ConnectionIsolation is the grant's acknowledged isolation mode for the bound
// cluster connection, empty without one or once the run has ended.
func (r *Run) ConnectionIsolation() string {
	if r.Check() != nil {
		return ""
	}
	return r.s.connectionIsolation
}

// Hosts lists declared host target names (M9).
func (r *Run) Hosts() []string {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.hosts)
}

// GrantPorts lists authorized ports from an active grant (M4).
func (r *Run) GrantPorts() []uint16 {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.grantPorts)
}

// GrantCIDRs lists authorized target CIDRs from a grant (M2/M4).
func (r *Run) GrantCIDRs() []netip.Prefix {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.grantCIDRs)
}

// VerificationToken returns the DNS control-proof token for active public runs (M4).
func (r *Run) VerificationToken() string {
	if !r.live() {
		return ""
	}
	return r.s.verificationToken
}

// ExcludedDomains lists excluded names.
func (r *Run) ExcludedDomains() []string { return slices.Clone(r.get().excludedDomains) }

// ExcludedCIDRs lists excluded ranges.
func (r *Run) ExcludedCIDRs() []netip.Prefix { return slices.Clone(r.get().excluded) }

// Exceptions are the finding exceptions loaded at run start. Like the other
// records they remain after the run ends: they permit no operation.
func (r *Run) Exceptions() findings.ExceptionSet { return r.get().exceptions }

// Digests are the SHA-256 values of the files read: config, grants, document,
// exceptions.
func (r *Run) Digests() map[string]string { return maps.Clone(r.get().digests) }

// NotAfter is the grant expiry, if there is a grant.
func (r *Run) NotAfter() (time.Time, bool) {
	return r.get().notAfter, !r.get().notAfter.IsZero()
}

// Settings is a copy of the validated configuration this run was built from.
// Changing it changes nothing. Take targets from Domains and CIDRs, not from it.
func (r *Run) Settings() config.Config { return r.get().settings.Clone() }

// Permissions. All are empty or false once the run has ended.

// Domains lists the names in scope after exclusions.
func (r *Run) Domains() []string {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.domains)
}

// CIDRs lists declared address ranges; exclusions still apply inside them.
func (r *Run) CIDRs() []netip.Prefix {
	if !r.live() {
		return nil
	}
	return slices.Clone(r.s.cidrs)
}

// AllowsName reports an exact canonical match with a name in scope.
func (r *Run) AllowsName(name string) bool { return r.live() && r.s.allowsName(name) }

// AllowsAddressTarget reports whether a is itself a declared target.
func (r *Run) AllowsAddressTarget(a netip.Addr) bool { return r.live() && r.s.allowsAddressTarget(a) }

// ScopePermitsDestination applies exclusions, blocked endpoints and the grant
// and the destination table to an address a name in scope might resolve to.
func (r *Run) ScopePermitsDestination(a netip.Addr) bool {
	return r.live() && r.s.permitsDestination(a)
}

// ScopePermitsAll reports whether every address a name resolved to is a
// permitted destination. One forbidden address blocks the target.
func (r *Run) ScopePermitsAll(addrs []netip.Addr) bool {
	return len(addrs) > 0 && !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !r.ScopePermitsDestination(a) })
}
