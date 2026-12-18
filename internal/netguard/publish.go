package netguard

import "github.com/umairmd385/infraguard/internal/findings"

// The guard creates the run's storage and keeps it (ADR-0013). These are the
// only two things a supervisor may add to it.

// Ended is closed once the guard can grant nothing more: the run ended, its
// storage failed, or the guard was closed. It does not say which.
func (g *Guard) Ended() <-chan struct{} { return g.ctx.Done() }

// AddEvidence stores one observation.
func (g *Guard) AddEvidence(e findings.Evidence) error { return g.store.AddEvidence(e) }

// Publish writes the run's report and returns its digest. The resolver and
// trust store are the ones this guard used, whatever the report says. The
// authorization is read again first, so that a run revoked since the watcher
// last looked cannot be published as complete.
func (g *Guard) Publish(rep findings.Report) (string, error) {
	_ = g.run.Check() // a failure ends the run, which the storage then sees
	g.recordTotals()
	rep.Resolver, rep.TrustStore, rep.TrustStoreSHA256 = g.resolver.String(), g.trustSource, g.trustSHA256
	return g.store.Publish(rep)
}
