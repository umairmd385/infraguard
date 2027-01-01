// Package netguard is the only way to the network (ADR-0002, 0011). Nothing in
// it is linked into the command yet (M1-D).
package netguard

import (
	"context"
	"crypto/x509"
	"errors"
	"github.com/umairmd385/infraguard/internal/protection"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/store"
)

// Errors.
var (
	ErrRefused = errors.New("operation refused: no handle permits it")
	ErrClosed  = errors.New("network guard is closed")
)

// ledger is what the guard needs of a run's storage.
type ledger interface {
	Audit(typ string, data map[string]string) error
	Context() context.Context
	Err() error
	Distrust(cause error)
	Seal(key []byte) error
	AddEvidence(findings.Evidence) error
	AddInput(raw []byte) error
	Publish(findings.Report) (string, error)
	Close() error
}

// createStore is replaced only by this package's tests.
var createStore = func(parent context.Context, root, runID string) (ledger, error) {
	s, err := store.Create(parent, root, runID, time.Now)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Guard belongs to one run and the storage it created for that run.
type Guard struct {
	root   string
	run    *authz.Run
	store  ledger
	ctx    context.Context // ends with the run, the storage or Close
	cancel context.CancelFunc

	resolver   netip.AddrPort
	maxQueries int64
	queries    atomic.Int64
	counts     dnsCounts
	flights    map[string]*flight // queries in progress; guarded by mu

	actions atomic.Int64          // identifies each network action in the ledger
	broken  atomic.Pointer[error] // the first ledger failure; nothing follows it
	// records is held for writing from an append until its failure, if any, is
	// latched, and for reading to admit anything. It is never held across
	// network input or output.
	records sync.RWMutex

	// Fixed in production; only this package's tests change them.
	permit                      func([]netip.Addr) bool
	port                        uint16
	roots                       *x509.CertPool // the trust snapshot of this run
	maxConnections, maxRequests int

	connections, requests, providerReqs map[string]int // per target/provider; guarded by mu

	trustSource, trustSHA256 string // identifies roots; fixed at open

	rates   rates
	pace    pacer
	watcher sync.WaitGroup

	mu      sync.Mutex
	handles map[*handle]bool        // issued and not released
	answers map[string]Answer       // first answer per name and type; guarded by mu
	pinned  map[string][]netip.Addr // verified active targets (VerifyControl); guarded by mu
}

// Unfinished reports whether any operation under the handle did not finish:
// refused, failed, abandoned or unrecorded. What such an operation would have
// observed is unknown, whatever the check says. Nothing clears it.
func (h Handle) Unfinished() bool {
	if h.h == nil {
		return true
	}
	h.h.guard.mu.Lock()
	defer h.h.guard.mu.Unlock()
	return h.h.unfinished
}

// note marks the handle if *err is a failure; deferred by every operation.
func (h Handle) note(err *error) {
	if *err != nil && h.h != nil {
		h.h.guard.mu.Lock()
		defer h.h.guard.mu.Unlock()
		h.h.unfinished = true
	}
}

// Handle permits one check on one asset to perform declared operations. The
// zero value permits nothing.
type Handle struct{ h *handle }

type handle struct {
	check, asset string
	ops          []string
	deadline     time.Time
	ctx          context.Context // ends with the guard, the deadline, release or failure
	cancel       context.CancelFunc
	failed       error             // guarded by Guard.mu
	unfinished   bool              // guarded by Guard.mu
	done         map[string]string // what completed under it, by member; guarded by Guard.mu
	guard        *Guard
}

// Err is why the handle's check has failed, or nil.
func (h Handle) Err() error {
	if h.h == nil {
		return ErrRefused
	}
	h.h.guard.mu.Lock()
	defer h.h.guard.mu.Unlock()
	return h.h.failed
}

// Open creates the run's storage from the run itself. No caller supplies a
// store or an identifier.
func Open(run *authz.Run, root string) (*Guard, error) { return open(run.Context(), run, root) }

// ErrAssessment is returned for an Assessment that was not made by Begin.
var ErrAssessment = errors.New("not an assessment of a run")

// Assessment is the context an audit runs under: the run's own context, bounded
// by a timeout and cancellable by the caller. It can only be made from a run, so
// storage opened under it always ends with the run's expiry or revocation as
// well as with the assessment's own end (IG-M1D-F05). There is no way to open a
// guard on a context that does not derive from its run.
type Assessment struct {
	run    *authz.Run
	ctx    context.Context
	cancel context.CancelFunc
}

// Begin starts an assessment of run that ends after timeout.
func Begin(run *authz.Run, timeout time.Duration) *Assessment {
	ctx, cancel := context.WithTimeout(run.Context(), timeout)
	return &Assessment{run: run, ctx: ctx, cancel: cancel}
}

// Context ends with the run, the timeout, or Cancel.
func (a *Assessment) Context() context.Context { return a.ctx }

// Cancel ends the assessment; the run itself continues until it ends.
func (a *Assessment) Cancel() { a.cancel() }

// OpenIn is Open under an assessment. The storage observes the assessment's
// context directly, so that a signal or the timeout is seen at every point of
// publication without anything forwarding it.
func OpenIn(a *Assessment, root string) (*Guard, error) {
	if a == nil || a.run == nil || a.ctx == nil {
		return nil, ErrAssessment
	}
	return open(a.ctx, a.run, root)
}

// InspectPublished verifies this guard's own run without releasing its key.
func (g *Guard) InspectPublished() (store.Result, error) {
	if g == nil || g.run == nil || g.root == "" {
		return store.Result{}, ErrRefused
	}
	key, _ := g.run.EncryptionKey()
	defer clear(key)
	return store.InspectWithKey(g.root, g.run.RunID(), key)
}

func open(ctx context.Context, run *authz.Run, root string) (*Guard, error) {
	if err := run.Check(); err != nil {
		return nil, err
	}
	if _, set := os.LookupEnv("GODEBUG"); set {
		return nil, ErrEnvironment
	}
	trust, err := loadTrust(trustSources)
	if err != nil {
		return nil, err
	}
	resolver := run.Settings().Resolver
	if !resolver.IsValid() {
		if resolver, err = systemResolver(); err != nil {
			return nil, err
		}
	}
	s, err := createStore(ctx, root, run.RunID())
	if err != nil {
		return nil, err
	}
	// Before anything raw can be stored. A run with a key that cannot be applied
	// does not start.
	key, sealed := run.EncryptionKey()
	if configured := run.Settings().Reporting.EncryptionKeyFile != "" || run.Settings().Reporting.KeyVault != ""; configured {
		var sealErr error
		if run.Settings().Reporting.Confidential {
			if confidential, ok := s.(interface{ SealConfidential([]byte) error }); ok {
				sealErr = confidential.SealConfidential(key)
			} else {
				sealErr = store.ErrSeal
			}
		} else {
			sealErr = s.Seal(key)
		}
		clear(key)
		if !sealed || sealErr != nil {
			_ = s.Close()
			return nil, errors.Join(run.Check(), store.ErrSeal)
		}
	}
	g := &Guard{root: root, run: run, store: s, handles: map[*handle]bool{},
		resolver: resolver, maxQueries: maxDNSQueries, answers: map[string]Answer{}, flights: map[string]*flight{},
		permit: run.ScopePermitsAll, port: 443, roots: trust.pool,
		trustSource: trust.source, trustSHA256: trust.sha256, maxConnections: maxConnections, maxRequests: maxRequests,
		connections: map[string]int{}, requests: map[string]int{}, providerReqs: map[string]int{}}
	a := run.Settings().Assessment
	g.rates = rates{dns: a.DNSPerSecond, tcp: a.TCPPerSecond, tcpEach: a.PerTargetTCPPerSecond,
		http: a.HTTPPerSecond, httpEach: a.PerTargetHTTPPerSecond}
	g.ctx, g.cancel = context.WithCancel(s.Context())
	data := map[string]string{"activity": run.Activity(), "network": run.Network(), "config": run.Digests()["config"], "resolver": resolver.String(), "trust_store": g.trustSource, "trust_sha256": g.trustSHA256}
	if id := run.GrantID(); id != "" {
		data["grant"] = id
	}
	if sealed {
		data["encryption"], data["key_id"] = "aes-256-gcm", protection.KeyID(key)
	}
	if err := s.Audit("authorization", data); err != nil {
		g.Close()
		return nil, err
	}
	g.watcher.Add(1)
	go g.watch()
	return g, nil
}

// watchEvery is how often authorization is re-read while the guard is open, so
// that revocation interrupts an operation already in flight.
const watchEvery = 500 * time.Millisecond

// watch ends with the guard. A failed check ends the run, which cancels every
// context an operation runs under.
func (g *Guard) watch() {
	defer g.watcher.Done()
	tick := time.NewTicker(watchEvery)
	defer tick.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-tick.C:
			_ = g.run.Check()
		}
	}
}

// Close releases every handle, interrupts actions and closes the storage.
func (g *Guard) Close() {
	defer g.watcher.Wait()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cancel()
	clear(g.handles)
	_ = g.store.Close()
}

// healthy reports whether anything at all may still be done.
func (g *Guard) healthy() error {
	if err := g.run.Check(); err != nil {
		return err
	}
	if err := g.store.Err(); err != nil {
		return err
	}
	if err := g.latched(); err != nil {
		return err
	}
	if g.ctx.Err() != nil {
		return ErrClosed
	}
	return nil
}

// refuse records a refusal. The refusal stands even if recording fails.
func (g *Guard) refuse(check, asset, op string) error {
	err := g.record("blocked", map[string]string{
		"check": clip(check), "asset": clip(asset), "operation": clip(op)})
	return errors.Join(ErrRefused, err)
}

func clip(s string) string { return strings.ToValidUTF8(s[:min(len(s), 512)], "?") }

// Issue grants ops to one planned check on one asset. Every operation must be
// one the check's module may perform on that asset; the guard decides that
// from the run, not from anything the caller says.
func (g *Guard) Issue(check, asset string, ops ...string) (Handle, error) {
	if err := g.healthy(); err != nil {
		return Handle{}, err
	}
	catalogue := planner.Catalogue()
	targetAllowed := slices.Contains(g.run.Domains(), asset)
	switch g.run.Activity() {
	case "passive":
		catalogue = planner.PassiveCatalogue()
	case "active":
		catalogue = planner.ActiveCatalogue()
		if !targetAllowed {
			targetAllowed = slices.ContainsFunc(g.run.CIDRs(), func(p netip.Prefix) bool { return p.String() == asset })
		}
	case "repository":
		catalogue = planner.RepoCatalogue()
		targetAllowed = slices.Contains(g.run.Repositories(), asset)
	case "cloud":
		catalogue = planner.CloudCatalogue()
		targetAllowed = slices.Contains(g.run.Accounts(), asset)
	case "kubernetes":
		catalogue = planner.K8sCatalogue()
		targetAllowed = slices.Contains(g.run.Clusters(), asset)
	case "host":
		catalogue = planner.HostCatalogue()
		targetAllowed = slices.Contains(g.run.Hosts(), asset)
	}
	i := slices.IndexFunc(catalogue, func(c planner.Check) bool { return c.ID == check })
	if i < 0 || !slices.Contains(g.run.Modules(), catalogue[i].Module) || !targetAllowed || len(ops) == 0 {
		return Handle{}, g.refuse(check, asset, "")
	}
	settings := g.run.Settings()
	allowed := permitted(catalogue[i].Module, asset, settings.Scope.DKIMSelectors[asset], g.run.Providers(),
		hostname.DeclaredParents(asset, g.run.Domains()))
	for _, op := range ops {
		if !allowed(op) {
			return Handle{}, g.refuse(check, asset, op)
		}
	}
	h := &handle{check: check, asset: asset, ops: slices.Clone(ops), guard: g,
		deadline: time.Now().Add(settings.Assessment.CheckTimeout)}
	if err := g.record("handle", map[string]string{"check": check, "asset": asset}); err != nil {
		return Handle{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return Handle{}, ErrClosed
	}
	h.ctx, h.cancel = context.WithDeadline(g.ctx, h.deadline)
	g.handles[h] = true
	return Handle{h}, nil
}

// Release ends a handle and whatever it has in flight.
func (g *Guard) Release(h Handle) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.handles[h.h] {
		delete(g.handles, h.h)
		h.h.cancel()
	}
}

// fail ends a handle's check and whatever it has in flight. g.mu is held.
func (h *handle) fail() {
	h.failed = ErrRefused
	if h.cancel != nil {
		h.cancel()
	}
}

// authority is nil while h may still be used. It is the one place that decides
// expiry: the deadline is read here, because the context's timer may not have
// acted yet, and a handle found expired is refused, recorded as "expired" and
// fails its check (ADR-0011, IG-M1C-F01) whichever boundary found it.
func (g *Guard) authority(h *handle) error {
	g.mu.Lock()
	expired := g.handles[h] && h.failed == nil && !time.Now().Before(h.deadline)
	if expired {
		h.fail()
	}
	refused := !g.handles[h] || h.failed != nil
	g.mu.Unlock()
	switch {
	case expired:
		return g.refuse(h.check, h.asset, "expired")
	case refused:
		return ErrRefused
	}
	return nil
}

// mayAct is asked immediately before something leaves: time has passed since
// the intent was recorded. A gap to the system call remains. An expired handle
// is refused, recorded and fails its check (ADR-0011).
func (g *Guard) mayAct(ctx context.Context, h *handle) error {
	if err := g.healthy(); err != nil {
		return err
	}
	// The context is read first: a deadline it reports means the handle's has
	// passed, and the expiry decision below, made last, then accounts for it.
	ctxErr := ctx.Err()
	if err := g.authority(h); err != nil {
		return err
	}
	return ctxErr
}

// use checks that h is this guard's, still open, unfailed, unexpired and grants op.
// Misusing an open handle fails its check.
func (g *Guard) use(h Handle, op string) error {
	g.mu.Lock()
	open := h.h != nil && g.handles[h.h]
	ok := open && h.h.failed == nil && time.Now().Before(h.h.deadline) && slices.Contains(h.h.ops, op)
	if open && !ok {
		h.h.fail()
	}
	g.mu.Unlock()
	switch {
	case ok:
		return nil
	case open:
		return g.refuse(h.h.check, h.h.asset, op)
	}
	return g.refuse("", "", op)
}

// perform runs one network action in the required order: handle, run and
// storage healthy; intent recorded durably; act under a context that every one
// of them can cancel; and release the result only if all still holds.
func perform[T any](ctx context.Context, g *Guard, h Handle, op string, action func(context.Context) (T, error)) (_ T, failed error) {
	var zero T
	defer h.note(&failed)
	// Health first, so a closed guard or ended run is reported as such.
	if err := g.healthy(); err != nil {
		return zero, err
	}
	if err := g.use(h, op); err != nil {
		return zero, err
	}
	settings := g.run.Settings().Assessment
	// For DNS this bounds the whole resolution; each exchange has its own timeout.
	record, timeout := "connection", settings.OperationTimeout
	if isDNS(op) {
		record = "query"
	}
	if err := g.record(record, map[string]string{"check": h.h.check, "asset": h.h.asset, "operation": op}); err != nil {
		return zero, err
	}

	// The operation ends with the handle, its own timeout, or the caller; when the
	// caller's context ends, its reason is the cause of the operation's.
	base, end := context.WithCancelCause(h.h.ctx)
	actx, stop := context.WithTimeout(base, timeout)
	defer func() { stop(); end(nil) }()
	defer context.AfterFunc(ctx, func() { end(context.Cause(ctx)) })()
	// Contexts first, the handle's expiry decision last (see mayAct).
	if err := errors.Join(ctx.Err(), actx.Err(), g.authority(h.h)); err != nil {
		return zero, err
	}

	result, err := action(actx)

	if late := errors.Join(g.healthy(), ctx.Err(), actx.Err(), g.authority(h.h)); late != nil {
		return zero, late
	}
	if err != nil {
		return zero, err
	}
	return result, nil
}
