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
	isolation, ctx := engine.NewIsolation(ctx)
	defer isolation.Close()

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

			var found []findings.Finding
			checks[idx], found = isolation.Check(pc.ID, pc.Target, func(held *engine.Held) (findings.Check, []findings.Finding) {
				inCheck(pc.ID)
				prov := trimDiscoveryPrefix(pc.ID)
				adapter, ok := passive.Lookup(prov)
				if !ok {
					return findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Skipped, Reason: "not_implemented"}, nil
				}
				desc := adapter.Describe()
				op := "provider:" + prov
				if desc.Binary {
					op = "sandbox:" + prov
				}
				refused := findings.Check{ID: pc.ID, Version: desc.Version, Target: pc.Target, State: findings.Error, Reason: "refused"}
				h, err := guard.Issue(pc.ID, pc.Target, op)
				if err != nil {
					return refused, nil
				}
				held.Defer(func() { guard.Release(h) })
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
						return refused, nil
					}
					held.Defer(proxy.Close)
					grade = func(c findings.Check) findings.Check { return judge(c, h.Unfinished, proxy) }
					req.EgressSocket, base = proxy.SocketPath, proxy.Context()
				}
				cctx, cancel := context.WithTimeout(base, settings.Assessment.CheckTimeout)
				out := passive.Run(cctx, adapter, req)
				cancel()

				c := out.Check
				if desc.Binary {
					c = grade(c)
				} else {
					// A provider answer the guard did not see finish passes nothing.
					held.Unfinished = h.Unfinished
				}
				rec.Add(out.Discovered, out.Dropped)
				return c, out.Findings
			})
			if len(found) > 0 {
				mu.Lock()
				addCollectedFindings(&collector, &internal, found)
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
		Internal: internal || isolation.Panicked(),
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
