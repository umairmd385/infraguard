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

func runActiveChecks(ctx context.Context, run *authz.Run, guard *netguard.Guard, plan []planner.Check, scannerDirs []string, settings config.Config, exceptions findings.ExceptionSet) engine.Results {
	checks := make([]findings.Check, len(plan))
	var (
		mu        sync.Mutex
		collector = findings.Collector{Exceptions: exceptions}
		internal  bool
	)

	canary := &sandbox.Canary{}
	// One Nuclei at a time: its rate limit is per process, and two would add up.
	var oneScan sync.Mutex
	// Verify live DNS control proof and CIDR pinning once per target before active scanning.
	verifiedIPs := map[string][]string{}
	verifiedTarget := map[string]bool{}
	isolation, ctx := engine.NewIsolation(ctx)
	defer isolation.Close()
	for _, c := range plan {
		if _, done := verifiedTarget[c.Target]; done {
			continue
		}
		verifiedTarget[c.Target] = false
		isolation.Check(c.ID, c.Target, func(held *engine.Held) (findings.Check, []findings.Finding) {
			h, herr := guard.Issue(c.ID, c.Target, "control:verify")
			if herr != nil {
				return findings.Check{}, nil
			}
			held.Defer(func() { guard.Release(h) })
			cctx, cancel := context.WithTimeout(ctx, settings.Assessment.CheckTimeout)
			held.Defer(cancel)
			addrs, verr := guard.VerifyControl(cctx, h)
			verifiedTarget[c.Target] = verr == nil
			if verr == nil && len(addrs) > 0 {
				ips := make([]string, 0, len(addrs))
				for _, a := range addrs {
					ips = append(ips, a.String())
				}
				verifiedIPs[c.Target] = ips
			}
			return findings.Check{}, nil
		})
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
			var found []findings.Finding
			checks[idx], found = isolation.Check(pc.ID, pc.Target, func(held *engine.Held) (findings.Check, []findings.Finding) {
				inCheck(pc.ID)
				refused := findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "refused"}
				if pc.ID == "active.vuln-check" {
					// Taken before the handle, whose deadline must not run while waiting.
					oneScan.Lock()
					held.Defer(oneScan.Unlock)
				}
				h, err := guard.Issue(pc.ID, pc.Target, "active:egress")
				if err != nil {
					return refused, nil
				}
				held.Defer(func() { guard.Release(h) })
				kind := "domain"
				scanTarget := ""
				var resolved []string
				if _, perr := netip.ParsePrefix(pc.Target); perr == nil {
					kind = "cidr"
				} else if ips := verifiedIPs[pc.Target]; len(ips) > 0 {
					scanTarget = scanAddress(ips)
					resolved = ips
				}
				req := active.Request{
					CheckID:           pc.ID,
					Target:            pc.Target,
					ScanTarget:        scanTarget,
					AssetKind:         kind,
					ResolvedIPs:       resolved,
					GrantedActivities: run.Activities(),
					GrantPorts:        run.GrantPorts(),
					Runner:            scannerRunner(guard, canary),
					Now:               time.Now().UTC(),
					BinSearchDirs:     scannerDirs,
					Rate:              scannerRate(settings.Assessment),
					Timeout:           settings.Assessment.CheckTimeout,
				}
				// Preflight first: a check that cannot run needs no proxy.
				if out, ready := active.Preflight(req); !ready {
					return out.Check, nil
				}
				proxy, err := openEgress(func(dir string) (*netguard.Egress, error) {
					return guard.StartActiveEgress(ctx, h, dir)
				})
				if err != nil {
					return refused, nil
				}
				held.Defer(proxy.Close)
				// The scanner ends with its proxy: what it says without one is not evidence.
				cctx, cancel := context.WithTimeout(proxy.Context(), settings.Assessment.CheckTimeout)
				req.EgressSocket = proxy.SocketPath
				out := active.Run(cctx, req)
				cancel()
				return judge(out.Check, h.Unfinished, proxy), out.Findings
			})
			if len(found) > 0 {
				mu.Lock()
				addCollectedFindings(&collector, &internal, found)
				mu.Unlock()
			}
		}(i, c)
	}
	wg.Wait()

	return engine.Results{
		Checks:   checks,
		Findings: collector.Findings(),
		Omitted:  collector.Omitted(),
		Internal: internal || isolation.Panicked(),
		Aborted:  ctx.Err() != nil || run.Check() != nil,
	}
}

// scannerRate is the request rate a scanner is told. The guard does not see the
// requests inside a tunnel, so the scanner has to keep the configured limit.
func scannerRate(a config.Assessment) int { return min(a.HTTPPerSecond, a.PerTargetHTTPPerSecond) }

// scanAddress is the one verified address of a name that a scanner is given:
// the first IPv4 address, or else the first.
func scanAddress(ips []string) string {
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
			return ip
		}
	}
	if len(ips) == 0 {
		return ""
	}
	return ips[0]
}

// scannerRunner starts scanners only when the start is on record and the
// sandbox has proven itself once for the run.
func scannerRunner(guard *netguard.Guard, canary *sandbox.Canary) sandbox.Runner {
	return sandbox.Runner{Canary: canary, Record: func(s sandbox.Start) error {
		return guard.RecordSubprocess(s.CheckID, s.Tool, s.SHA256, s.Args)
	}}
}

// scannerProxy is the proxy of one check, in a private directory of its own.
type scannerProxy struct {
	*netguard.Egress
	dir string
}

// Close closes the proxy and removes its directory. It may be called again.
func (p scannerProxy) Close() {
	p.Egress.Close()
	_ = os.RemoveAll(p.dir)
}

func openEgress(start func(dir string) (*netguard.Egress, error)) (_ scannerProxy, failed error) {
	tmp, err := os.MkdirTemp("", "ig-egress-*") // mode 0700
	if err != nil {
		return scannerProxy{}, err
	}
	defer func() {
		if failed != nil {
			_ = os.RemoveAll(tmp)
		}
	}()
	dir, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		return scannerProxy{}, err
	}
	proxy, err := start(dir)
	if err != nil {
		return scannerProxy{}, err
	}
	return scannerProxy{proxy, tmp}, nil
}

// judge closes a scanner's proxy and only then grades its result: connections
// that still waited are known to be unfinished once the proxy has closed. A
// scanner cannot tell a connection its proxy turned away from a closed port, nor
// can one that reached nothing through it have seen anything, so neither passes
// nor is complete. A nil proxy is one that was never there.
func judge(c findings.Check, unfinished func() bool, proxy interface {
	Close()
	Served() int64
}) findings.Check {
	served := int64(0)
	if proxy != nil {
		proxy.Close()
		served = proxy.Served()
	}
	if served > 0 && !unfinished() {
		return c
	}
	switch c.State {
	case findings.Pass:
		return findings.Check{ID: c.ID, Version: c.Version, Target: c.Target, State: findings.Error, Reason: "failed"}
	case findings.Warning:
		c.Completeness = findings.Partial
		if c.Reason == "" {
			c.Reason = "scanner_limit_reached"
		}
	}
	return c
}

func runRepoChecks(ctx context.Context, run *authz.Run, guard *netguard.Guard, plan []planner.Check, settings config.Config, exceptions findings.ExceptionSet) engine.Results {
	checks := make([]findings.Check, len(plan))
	var (
		mu        sync.Mutex
		collector = findings.Collector{Exceptions: exceptions}
		internal  bool
	)
	canary := &sandbox.Canary{}
	sem := make(chan struct{}, max(1, settings.Assessment.Concurrency))
	var wg sync.WaitGroup
	isolation, ctx := engine.NewIsolation(ctx)
	defer isolation.Close()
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
				h, err := guard.Issue(pc.ID, pc.Target, "sandbox:offline")
				if err != nil {
					return findings.Check{ID: pc.ID, Version: "1", Target: pc.Target, State: findings.Error, Reason: "refused"}, nil
				}
				held.Defer(func() { guard.Release(h) })
				held.Unfinished = h.Unfinished
				cctx, cancel := context.WithTimeout(ctx, settings.Assessment.CheckTimeout)
				held.Defer(cancel)
				held.Context = cctx
				out := repo.Run(cctx, repo.Request{
					RepoDir: pc.Target,
					Runner:  scannerRunner(guard, canary),
					Now:     time.Now().UTC(),
				})
				return out.Check, out.Findings
			})
			if len(found) > 0 {
				mu.Lock()
				addCollectedFindings(&collector, &internal, found)
				mu.Unlock()
			}
		}(i, c)
	}
	wg.Wait()

	return engine.Results{
		Checks:   checks,
		Findings: collector.Findings(),
		Omitted:  collector.Omitted(),
		Internal: internal || isolation.Panicked(),
		Aborted:  ctx.Err() != nil || run.Check() != nil,
	}
}
