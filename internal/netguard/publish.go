package netguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// CollectionContext ends when the guard, storage or assessment ends.
func (g *Guard) CollectionContext() context.Context { return g.ctx }

// RecordCollection records a native Kubernetes collection decision before
// the request or its result is used. No credentials or response bodies enter
// the ledger.
func (g *Guard) RecordCollection(target, operation, decision string) error {
	if g.healthy() != nil || g.run.Check() != nil || g.run.Activity() != "kubernetes" ||
		g.run.Digests()["connection"] == "" ||
		!slices.Contains(g.run.Clusters(), target) ||
		!slices.Contains([]string{"identity", "cluster_identity", "namespaces", "pods"}, operation) ||
		!slices.Contains([]string{"allowed", "completed", "failed"}, decision) {
		return errors.New("collection decision refused")
	}
	return g.record("authorization", map[string]string{"asset": target, "operation": operation,
		"decision": decision, "connection_sha256": g.run.Digests()["connection"]})
}

// The guard creates the run's storage and keeps it (ADR-0013). These are the
// only things a supervisor may add to it.

// Ended is closed once the guard can grant nothing more: the run ended, its
// storage failed, or the guard was closed. It does not say which.
func (g *Guard) Ended() <-chan struct{} { return g.ctx.Done() }

// AddEvidence stores one observation.
func (g *Guard) AddEvidence(e findings.Evidence) error { return g.store.AddEvidence(e) }

// AddInput keeps the exact bytes of the snapshot the run evaluates.
func (g *Guard) AddInput(raw []byte) error { return g.store.AddInput(raw) }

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

// RecordSubprocess puts a scanner start on record before the process exists. An
// error means it must not start. The arguments are recorded as a JSON list, cut
// at the ledger's value limit, and as the digest of the whole list.
func (g *Guard) RecordSubprocess(checkID, tool, binarySHA256 string, args []string) error {
	list, err := json.Marshal(args)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(list)
	return g.record("subprocess", map[string]string{"check_id": checkID, "tool": tool,
		"binary_sha256": binarySHA256, "argc": strconv.Itoa(len(args)), "args": string(list),
		"args_sha256": hex.EncodeToString(sum[:])})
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
