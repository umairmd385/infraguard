package cli

import (
	"context"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/passive"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

func runPassiveChecks(ctx context.Context, run *authz.Run, guard *netguard.Guard, plan []planner.Check, env Env, settings config.Config, exceptions findings.ExceptionSet) (engine.Results, []findings.DiscoveredAsset, int) {
	return runPassiveChecksWith(ctx, run, guard, guard, scannerRunner(guard, &sandbox.Canary{}), plan, env, settings, exceptions, time.Now().UTC())
}

func runPassiveChecksWith(ctx context.Context, run *authz.Run, guard *netguard.Guard, client passive.ProviderClient, runner passive.SandboxRunner, plan []planner.Check, env Env, settings config.Config, exceptions findings.ExceptionSet, now time.Time) (engine.Results, []findings.DiscoveredAsset, int) {
	checks := make([]findings.Check, len(plan))
	var (
		mu        sync.Mutex
		collector = findings.Collector{Exceptions: exceptions}
		internal  bool
		rec       passive.Recorder
	)
	sem := make(chan struct{}, max(1, settings.Assessment.Concurrency))
	var wg sync.WaitGroup

	var shodanKey, censysToken string
	if env.LookupEnv != nil {
		if settings.ShodanKeyEnv != "" {
			shodanKey, _ = env.LookupEnv(settings.ShodanKeyEnv)
		}
		censysToken, _ = env.LookupEnv("INFRAGUARD_CENSYS_TOKEN")
	}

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

			prov := trimDiscoveryPrefix(pc.ID)
			adapter, ok := passive.Lookup(prov)
			if !ok {
				checks[idx] = findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Skipped, Reason: "not_implemented"}
				return
			}
			desc := adapter.Describe()
			op := "provider:" + prov
			if desc.Binary {
				op = "sandbox:" + prov
			}
			h, err := guard.Issue(pc.ID, pc.Target, op)
			if err != nil {
				checks[idx] = findings.Check{ID: pc.ID, Version: desc.Version, Target: pc.Target, State: findings.Error, Reason: "refused"}
				return
			}
			defer guard.Release(h)
			apiKey := ""
			switch prov {
			case "shodan":
				apiKey = shodanKey
			case "censys":
				apiKey = censysToken
			}
			req := passive.Request{
				Target:          pc.Target,
				ExcludedDomains: run.ExcludedDomains(),
				Client:          client,
				Handle:          h,
				Runner:          runner,
				APIKey:          apiKey,
				Now:             now,
			}
			base := ctx
			// Preflight first: a scanner that is not enabled needs no proxy.
			ready := false
			if desc.Binary {
				ready, _, _ = adapter.Preflight(req)
			}
			grade := func(c findings.Check) findings.Check { return judge(c, h.Unfinished, nil) }
			if ready {
				proxy, err := openEgress(func(dir string) (*netguard.Egress, error) {
					return guard.StartProviderEgress(ctx, h, dir)
				})
				if err != nil {
					checks[idx] = findings.Check{ID: pc.ID, Version: desc.Version, Target: pc.Target, State: findings.Error, Reason: "refused"}
					return
				}
				defer proxy.Close()
				grade = func(c findings.Check) findings.Check { return judge(c, h.Unfinished, proxy) }
				req.EgressSocket, base = proxy.SocketPath, proxy.Context()
			}
			cctx, cancel := context.WithTimeout(base, settings.Assessment.CheckTimeout)
			out := passive.Run(cctx, adapter, req)
			cancel()

			checks[idx] = out.Check
			if desc.Binary {
				checks[idx] = grade(out.Check)
			}
			rec.Add(out.Discovered, out.Dropped)
			if len(out.Findings) > 0 {
				mu.Lock()
				addCollectedFindings(&collector, &internal, out.Findings)
				mu.Unlock()
			}
		}(i, c)
	}
	wg.Wait()

	discovered, dropped := rec.Snapshot()
	return engine.Results{
		Checks:   checks,
		Findings: collector.Findings(),
		Omitted:  collector.Omitted(),
		Internal: internal,
		Aborted:  ctx.Err() != nil || run.Check() != nil,
	}, discovered, dropped
}

func trimDiscoveryPrefix(id string) string {
	const pfx = "discovery."
	if len(id) > len(pfx) && id[:len(pfx)] == pfx {
		return id[len(pfx):]
	}
	return id
}
