package cli

import (
	"context"
	"os"
	"path/filepath"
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
	return runPassiveChecksWith(ctx, run, guard, guard, sandbox.Runner{}, plan, env, settings, exceptions, time.Now().UTC())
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

	var providerSock string
	for _, c := range plan {
		if a, ok := passive.Lookup(trimDiscoveryPrefix(c.ID)); ok && a.Describe().Binary {
			if tmpDir, terr := os.MkdirTemp("", "ig-pe-*"); terr == nil {
				if sockDir, serr := filepath.EvalSymlinks(tmpDir); serr == nil {
					_ = os.Chmod(sockDir, 0o700)
					if pe, perr := netguard.StartProviderEgress(ctx, sockDir, netguard.ProviderPolicy{
						AllowedHosts:  netguard.DefaultPassiveBinaryHosts,
						RatePerSecond: settings.Assessment.HTTPPerSecond,
					}); perr == nil {
						providerSock = pe.SocketPath
						defer pe.Close()
					}
				}
				defer func() { _ = os.RemoveAll(tmpDir) }()
			}
			break
		}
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
			cctx, cancel := context.WithTimeout(ctx, settings.Assessment.CheckTimeout)
			apiKey := ""
			switch prov {
			case "shodan":
				apiKey = shodanKey
			case "censys":
				apiKey = censysToken
			}
			out := passive.Run(cctx, adapter, passive.Request{
				Target:          pc.Target,
				ExcludedDomains: run.ExcludedDomains(),
				Client:          client,
				Handle:          h,
				Runner:          runner,
				APIKey:          apiKey,
				EgressSocket:    providerSock,
				Now:             now,
			})
			cancel()
			guard.Release(h)

			checks[idx] = out.Check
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
