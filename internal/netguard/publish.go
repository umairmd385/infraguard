package netguard

import (
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// The guard creates the run's storage and keeps it (ADR-0013). These are the
// only things a supervisor may add to it.

// Ended is closed once the guard can grant nothing more: the run ended, its
// storage failed, or the guard was closed. It does not say which.
func (g *Guard) Ended() <-chan struct{} { return g.ctx.Done() }

// AddEvidence stores one observation.
func (g *Guard) AddEvidence(e findings.Evidence) error { return g.store.AddEvidence(e) }

// RecordExceptions puts the exceptions that accepted a finding on record, before
// the report that relies on them. It stops at the first that cannot be written,
// which ends the guard as any unwritten record does.
func (g *Guard) RecordExceptions(applied []findings.Exception) error {
	for _, e := range applied {
		if err := g.record("exception", map[string]string{"exception_id": e.ID, "fingerprint": e.Fingerprint,
			"document_sha256": e.DocumentSHA256, "not_after": e.NotAfter.UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
	}
	return nil
}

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
