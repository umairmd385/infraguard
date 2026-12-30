package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/awscollect"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/kubecollect"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/safefile"
)

func runInfraChecks(ctx context.Context, run *authz.Run, guard *netguard.Guard, plan []planner.Check, settings config.Config, exceptions findings.ExceptionSet) (results engine.Results) {
	connected := settings.Infra.KubernetesConnectionFile != "" || settings.Infra.AWSConnectionFile != ""
	if settings.Infra.SnapshotFile == "" && !connected {
		return markAllInfra(plan, findings.Skipped, "connector_unavailable", false)
	}

	awsJSON, k8sYAML, hostPaths := infra.PublishedPolicies()
	var policyErr error
	switch run.Activity() {
	case "cloud":
		policyErr = infra.VerifyAWSLeastPrivilege(awsJSON)
	case "kubernetes":
		policyErr = infra.VerifyK8sLeastPrivilege(k8sYAML)
	case "host":
		policyErr = infra.VerifyHostReadOnlyProfile(hostPaths)
	}
	if policyErr != nil {
		return markAllInfra(plan, findings.Error, "policy_violation", true)
	}

	var raw []byte
	var err error
	if settings.Infra.KubernetesConnectionFile != "" {
		if len(run.Clusters()) != 1 {
			return markAllInfra(plan, findings.Error, "collection_scope_invalid", false)
		}
		target := run.Clusters()[0]
		raw, err = kubecollect.Collect(ctx, guard, target, run.ConnectionIsolation(), run.Modules())
	} else if settings.Infra.AWSConnectionFile != "" {
		if len(run.Accounts()) != 1 {
			return markAllInfra(plan, findings.Error, "collection_scope_invalid", false)
		}
		raw, err = awscollect.Collect(ctx, guard, run.Accounts()[0], run.Modules())
	} else {
		raw, err = safefile.Read(settings.Infra.SnapshotFile, infra.MaxSnapshot)
	}
	if err != nil {
		if connected {
			return markAllInfra(plan, findings.Error, "collection_failed", false)
		}
		return markAllInfra(plan, findings.Error, "snapshot_unreadable", false)
	}

	// The digest of exactly the bytes read, on every result from here on.
	sum := sha256.Sum256(raw)
	defer func() { results.InputDigests = map[string]string{"snapshot": hex.EncodeToString(sum[:])} }()

	var (
		awsSnap  infra.AWSSnapshot
		k8sSnap  infra.K8sSnapshot
		hostSnap infra.HostSnapshot
		meta     *infra.SnapshotMetadata
	)
	switch run.Activity() {
	case "cloud":
		awsSnap, err = infra.ParseAWSSnapshot(raw)
		meta = awsSnap.Metadata
	case "kubernetes":
		k8sSnap, err = infra.ParseK8sSnapshot(raw)
		meta = k8sSnap.Metadata
	case "host":
		hostSnap, err = infra.ParseHostSnapshot(raw)
		meta = hostSnap.Metadata
	}
	if err != nil {
		return markAllInfra(plan, findings.Error, "snapshot_invalid", false)
	}
	// Kept once it is known to be a snapshot, so that a wrong snapshot_file is
	// never copied.
	if err := guard.AddInput(raw); err != nil {
		if ctx.Err() != nil {
			return markAllInfra(plan, findings.Error, "cancelled", false)
		}
		return markAllInfra(plan, findings.Error, "snapshot_copy_failed", true)
	}
	if meta == nil {
		meta = &infra.SnapshotMetadata{}
	}
	if infra.CheckSnapshotFreshness(meta.ExportedAt, settings.Infra.MaxSnapshotAge, time.Now().UTC()) != nil {
		return markAllInfra(plan, findings.Skipped, "snapshot_stale", false)
	}

	targets := map[string]bool{}
	for _, pc := range plan {
		targets[pc.Target] = true
	}

	checks := make([]findings.Check, len(plan))
	collector := findings.Collector{Exceptions: exceptions}
	// Added once everything is found: what the limits keep is chosen from the
	// whole run.
	var found []findings.Finding
	// A module can produce several planned checks. Evaluate it once per target
	// and reuse its results instead of rebuilding all findings for every check.
	type moduleKey struct{ target, module string }
	type moduleResult struct {
		checks   []findings.Check
		findings map[string][]findings.Finding
	}
	modules := map[moduleKey]moduleResult{}
	isolation, ctx := engine.NewIsolation(ctx)
	defer isolation.Close()
	for i, pc := range plan {
		if ctx.Err() != nil {
			checks[i] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "cancelled"}
			continue
		}
		if reason := infra.CheckTarget(meta.Target, pc.Target, len(targets)); reason != "" {
			checks[i] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: reason}
			continue
		}
		var modFinds []findings.Finding
		checks[i], modFinds = isolation.Check(pc.ID, pc.Target, func(held *engine.Held) (findings.Check, []findings.Finding) {
			h, err := guard.Issue(pc.ID, pc.Target, "snapshot:offline")
			if err != nil {
				return findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "refused"}, nil
			}
			held.Defer(func() { guard.Release(h) })
			held.Unfinished = h.Unfinished
			inCheck(pc.ID)
			key := moduleKey{pc.Target, pc.Module}
			mod, ok := modules[key]
			if !ok {
				var all []findings.Finding
				switch run.Activity() {
				case "cloud":
					mod.checks, all = infra.EvaluateAWS(pc.Target, []string{pc.Module}, awsSnap)
				case "kubernetes":
					mod.checks, all = infra.EvaluateK8s(pc.Target, []string{pc.Module}, k8sSnap)
				case "host":
					mod.checks, all = infra.EvaluateHost(pc.Target, []string{pc.Module}, hostSnap)
				}
				mod.findings = make(map[string][]findings.Finding)
				for _, f := range all {
					mod.findings[f.CheckID] = append(mod.findings[f.CheckID], f)
				}
				modules[key] = mod
			}
			modChecks, modFinds := mod.checks, mod.findings[pc.ID]
			// A module may hold several checks; this plan entry is one of them.
			if n := slices.IndexFunc(modChecks, func(c findings.Check) bool { return c.ID == pc.ID }); n >= 0 {
				return modChecks[n], modFinds
			}
			return findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "internal"}, modFinds
		})
		found = append(found, modFinds...)
	}
	internal := collector.AddRun(found)

	return engine.Results{
		Checks:   checks,
		Findings: collector.Findings(),
		Omitted:  collector.Omitted(),
		Internal: internal || infra.LacksEvidence(found) || isolation.Panicked(),
		Aborted:  ctx.Err() != nil || run.Check() != nil,
	}
}

func addCollectedFindings(c *findings.Collector, internal *bool, list []findings.Finding) {
	for _, f := range list {
		if err := c.Add(f); err != nil && !errors.Is(err, findings.ErrOmitted) && !errors.Is(err, findings.ErrDuplicate) {
			*internal = true
		}
	}
}

func markAllInfra(plan []planner.Check, state findings.State, reason string, internal bool) engine.Results {
	checks := make([]findings.Check, len(plan))
	for i, c := range plan {
		checks[i] = findings.Check{ID: c.ID, Version: "1", Target: c.Target, State: state, Reason: reason}
	}
	return engine.Results{Checks: checks, Internal: internal}
}
