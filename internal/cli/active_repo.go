package cli

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/active"
	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/repo"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

func runActiveChecks(ctx context.Context, run *authz.Run, guard *netguard.Guard, plan []planner.Check, settings config.Config, exceptions findings.ExceptionSet) engine.Results {
	checks := make([]findings.Check, len(plan))
	var (
		mu        sync.Mutex
		collector = findings.Collector{Exceptions: exceptions}
		internal  bool
	)

	tmpDir, err := os.MkdirTemp("", "ig-egress-*")
	if err != nil {
		return markAllActiveError(plan, "failed", true)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	sockDir, err := filepath.EvalSymlinks(tmpDir)
	if err != nil {
		return markAllActiveError(plan, "failed", true)
	}
	_ = os.Chmod(sockDir, 0o700)

	ae, err := netguard.StartActiveEgress(ctx, sockDir, netguard.ActivePolicy{
		CIDRs:         run.GrantCIDRs(),
		ExcludedCIDRs: run.ExcludedCIDRs(),
		Ports:         run.GrantPorts(),
		Private:       run.Network() == "private",
		RatePerSecond: settings.Assessment.TCPPerSecond,
	})
	if err != nil {
		return markAllActiveError(plan, "refused", false)
	}
	defer ae.Close()

	// Verify live DNS control proof and CIDR pinning once per target before active scanning.
	verifiedIPs := map[string][]string{}
	verifiedTarget := map[string]bool{}
	for _, c := range plan {
		if _, done := verifiedTarget[c.Target]; done {
			continue
		}
		h, herr := guard.Issue(c.ID, c.Target, "control:verify")
		if herr != nil {
			verifiedTarget[c.Target] = false
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, settings.Assessment.CheckTimeout)
		addrs, verr := guard.VerifyControl(cctx, h)
		cancel()
		guard.Release(h)
		verifiedTarget[c.Target] = verr == nil
		if verr == nil && len(addrs) > 0 {
			ips := make([]string, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.String())
			}
			verifiedIPs[c.Target] = ips
		}
	}

	sem := make(chan struct{}, max(1, settings.Assessment.Concurrency))
	var wg sync.WaitGroup
	for i, c := range plan {
		if !verifiedTarget[c.Target] {
			reason := "control_proof_failed"
			if ctx.Err() != nil {
				reason = "cancelled"
			}
			checks[i] = findings.Check{ID: c.ID, Version: "1", Target: c.Target, State: findings.Error, Reason: reason}
			continue
		}
		wg.Add(1)
		go func(idx int, pc planner.Check) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				checks[idx] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "cancelled"}
				return
			}
			h, err := guard.Issue(pc.ID, pc.Target, "active:egress")
			if err != nil {
				checks[idx] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "refused"}
				return
			}
			kind := "domain"
			scanTarget := ""
			var resolved []string
			if _, perr := netip.ParsePrefix(pc.Target); perr == nil {
				kind = "cidr"
			} else if ips := verifiedIPs[pc.Target]; len(ips) > 0 {
				scanTarget = ips[0]
				resolved = ips
			}
			cctx, cancel := context.WithTimeout(ctx, settings.Assessment.CheckTimeout)
			out := active.Run(cctx, active.Request{
				CheckID:           pc.ID,
				Target:            pc.Target,
				ScanTarget:        scanTarget,
				AssetKind:         kind,
				ResolvedIPs:       resolved,
				GrantedActivities: run.Activities(),
				GrantPorts:        run.GrantPorts(),
				EgressSocket:      ae.SocketPath,
				Runner:            sandbox.Runner{},
				Now:               time.Now().UTC(),
			})
			cancel()
			guard.Release(h)

			checks[idx] = out.Check
			if len(out.Findings) > 0 {
				mu.Lock()
				addCollectedFindings(&collector, &internal, out.Findings)
				mu.Unlock()
			}
		}(i, c)
	}
	wg.Wait()

	return engine.Results{
		Checks:   checks,
		Findings: collector.Findings(),
		Omitted:  collector.Omitted(),
		Internal: internal,
		Aborted:  ctx.Err() != nil || run.Check() != nil,
	}
}

func runRepoChecks(ctx context.Context, run *authz.Run, guard *netguard.Guard, plan []planner.Check, settings config.Config, exceptions findings.ExceptionSet) engine.Results {
	checks := make([]findings.Check, len(plan))
	var (
		mu        sync.Mutex
		collector = findings.Collector{Exceptions: exceptions}
		internal  bool
	)
	sem := make(chan struct{}, max(1, settings.Assessment.Concurrency))
	var wg sync.WaitGroup
	for i, c := range plan {
		wg.Add(1)
		go func(idx int, pc planner.Check) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				checks[idx] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "cancelled"}
				return
			}
			h, err := guard.Issue(pc.ID, pc.Target, "sandbox:offline")
			if err != nil {
				checks[idx] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "refused"}
				return
			}
			cctx, cancel := context.WithTimeout(ctx, settings.Assessment.CheckTimeout)
			out := repo.Run(cctx, repo.Request{
				RepoDir: pc.Target,
				Runner:  sandbox.Runner{},
				Now:     time.Now().UTC(),
			})
			cancel()
			guard.Release(h)

			checks[idx] = out.Check
			if len(out.Findings) > 0 {
				mu.Lock()
				addCollectedFindings(&collector, &internal, out.Findings)
				mu.Unlock()
			}
		}(i, c)
	}
	wg.Wait()

	return engine.Results{
		Checks:   checks,
		Findings: collector.Findings(),
		Omitted:  collector.Omitted(),
		Internal: internal,
		Aborted:  ctx.Err() != nil || run.Check() != nil,
	}
}

func markAllActiveError(plan []planner.Check, reason string, internal bool) engine.Results {
	checks := make([]findings.Check, len(plan))
	for i, c := range plan {
		checks[i] = findings.Check{ID: c.ID, Version: "1", Target: c.Target, State: findings.Error, Reason: reason}
	}
	return engine.Results{Checks: checks, Internal: internal}
}
