package cli

import (
	"context"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/safefile"
)

func runInfraChecks(ctx context.Context, run *authz.Run, guard *netguard.Guard, plan []planner.Check, settings config.Config) engine.Results {
	if settings.Infra.SnapshotFile == "" {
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

	raw, err := safefile.Read(settings.Infra.SnapshotFile, infra.MaxSnapshot)
	if err != nil {
		return markAllInfra(plan, findings.Error, "snapshot_unreadable", false)
	}

	var (
		awsSnap    infra.AWSSnapshot
		k8sSnap    infra.K8sSnapshot
		hostSnap   infra.HostSnapshot
		exportedAt string
	)
	switch run.Activity() {
	case "cloud":
		awsSnap, err = infra.ParseAWSSnapshot(raw)
		if err == nil && awsSnap.Metadata != nil {
			exportedAt = awsSnap.Metadata.ExportedAt
		}
	case "kubernetes":
		k8sSnap, err = infra.ParseK8sSnapshot(raw)
		if err == nil && k8sSnap.Metadata != nil {
			exportedAt = k8sSnap.Metadata.ExportedAt
		}
	case "host":
		hostSnap, err = infra.ParseHostSnapshot(raw)
		if err == nil && hostSnap.Metadata != nil {
			exportedAt = hostSnap.Metadata.ExportedAt
		}
	}
	if err != nil {
		return markAllInfra(plan, findings.Error, "snapshot_invalid", false)
	}
	if infra.CheckSnapshotFreshness(exportedAt, settings.Infra.MaxSnapshotAge, time.Now().UTC()) != nil {
		return markAllInfra(plan, findings.Skipped, "snapshot_stale", false)
	}

	checks := make([]findings.Check, len(plan))
	var allFinds []findings.Finding
	for i, pc := range plan {
		if ctx.Err() != nil {
			checks[i] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "cancelled"}
			continue
		}
		h, err := guard.Issue(pc.ID, pc.Target, "snapshot:offline")
		if err != nil {
			checks[i] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "refused"}
			continue
		}
		var modChecks []findings.Check
		var modFinds []findings.Finding
		switch run.Activity() {
		case "cloud":
			modChecks, modFinds = infra.EvaluateAWS(pc.Target, []string{pc.Module}, awsSnap)
		case "kubernetes":
			modChecks, modFinds = infra.EvaluateK8s(pc.Target, []string{pc.Module}, k8sSnap)
		case "host":
			modChecks, modFinds = infra.EvaluateHost(pc.Target, []string{pc.Module}, hostSnap)
		}
		guard.Release(h)
		if len(modChecks) == 1 {
			checks[i] = modChecks[0]
		} else {
			checks[i] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "internal"}
		}
		allFinds = append(allFinds, modFinds...)
	}

	return engine.Results{
		Checks:   checks,
		Findings: allFinds,
		Aborted:  ctx.Err() != nil || run.Check() != nil,
	}
}

func markAllInfra(plan []planner.Check, state findings.State, reason string, internal bool) engine.Results {
	checks := make([]findings.Check, len(plan))
	for i, c := range plan {
		checks[i] = findings.Check{ID: c.ID, Version: "1", Target: c.Target, State: state, Reason: reason}
	}
	return engine.Results{Checks: checks, Internal: internal}
}
