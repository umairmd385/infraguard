package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/inventory"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/platform"
	"github.com/umairmd385/infraguard/internal/store"
)

// checksFor supplies the checks of a plan. This build has none (D-1): every
// planned check is reported SKIPPED not_implemented and nothing is sent. Only
// the infraguard_testchecks build replaces it.
var checksFor = func(*engine.Supervisor, []planner.Check) {}

// expectFor supplies the scope of a planned check. This build knows none, so
// nothing can be complete.
var expectFor = func(planner.Check) *engine.Scope { return nil }

// audit runs the plan under supervision and publishes what happened. The
// exceptions are the run's, or none.
func audit(run *authz.Run, exceptions findings.ExceptionSet, env Env, out, diag *output.Sink, publishedHook ...func(store.Result)) int {
	start := time.Now()
	settings := run.Settings()
	plan := planner.Build(run).Checks
	if len(plan) > engine.MaxChecks {
		diag.Line("refusing to audit: the plan exceeds %d checks", engine.MaxChecks)
		return ExitUnmet
	}

	// Refuse before anything is created: publication relies on every one of these.
	if probes := platform.Probe(env.System); !platform.Passed(probes) {
		for _, r := range probes {
			if !r.OK {
				diag.Line("refusing to audit: %s: %s", r.Name, r.Detail)
			}
		}
		return ExitUnmet
	}

	warnRoot(env, run.Activity(), diag.Line)

	assessment := netguard.Begin(run, settings.Assessment.RunTimeout)
	ctx, cancel := assessment.Context(), assessment.Cancel
	defer cancel()
	// The signal goroutine and this one share the diagnostics.
	var mu sync.Mutex
	say := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		diag.Line(format, args...)
	}
	defer watchSignals(env, cancel, say)()

	root := settings.Reporting.OutputDirectory
	// The storage is given this context, so a signal or the run timeout is seen
	// by every step of publication directly (IG-M1D-F02, IG-M1D-R1-01).
	guard, err := netguard.OpenIn(assessment, root)
	if err != nil {
		say("refusing to audit: %s", err)
		return openFailureCode(run, err)
	}
	defer guard.Close()
	registry, err := registerChecks(guard, settings.Scope.DKIMSelectors, run.Domains()...)
	if err != nil {
		say("internal error: %s", err)
		return ExitInternal
	}
	say("audit started: run %s, %d planned checks", run.RunID(), len(plan))

	supervisor := &engine.Supervisor{Guard: guard, Registry: registry, Expect: expectFor,
		ExpectWithGuard: expectWithGuard(guard, settings.Scope.DKIMSelectors),
		Concurrency:     settings.Assessment.Concurrency, CheckTimeout: settings.Assessment.CheckTimeout,
		Exceptions: exceptions}
	checksFor(supervisor, plan) // fixture builds inject test stubs here
	if len(supervisor.Checks) > 0 {
		supervisor.Registry = engine.Registry{}
		supervisor.ExpectWithGuard = nil
	}
	var got engine.Results
	var discovered []findings.DiscoveredAsset
	if len(supervisor.Checks) == 0 {
		switch run.Activity() {
		case "passive":
			var dropped int
			got, discovered, dropped = runPassiveChecks(ctx, run, guard, plan, env, settings, exceptions)
			say("passive discovery completed: %d discovered, %d out-of-scope dropped", len(discovered), dropped)
			if len(discovered) > 0 {
				if ierr := persistInventory(root, discovered, &got, inventory.Append); ierr != nil {
					say("inventory persistence failed: %s", ierr)
				}
			}
			var merr error
			discovered, _, merr = inventory.Merge(nil, discovered)
			if merr != nil {
				got.Internal = true
				discovered = nil
			}
		case "active":
			got = runActiveChecks(ctx, run, guard, plan, env.ScannerDirs, settings, exceptions)
		case "repository":
			got = runRepoChecks(ctx, run, guard, plan, settings, exceptions)
		case "cloud", "kubernetes", "host":
			got = runInfraChecks(ctx, run, guard, plan, settings, exceptions)
		default:
			got, err = supervisor.Run(ctx, plan)
			if err != nil {
				say("internal error: %s", err)
				return ExitInternal
			}
		}
	} else {
		got, err = supervisor.Run(ctx, plan)
		if err != nil {
			say("internal error: %s", err)
			return ExitInternal
		}
	}
	during("before-publish", run)
	got.Aborted = got.Aborted || ctx.Err() != nil || run.Check() != nil
	if err := guard.RecordExceptions(exceptions.Applied(got.Findings)); err != nil {
		say("exceptions could not be recorded: %s", err)
		got.Aborted = true
	}

	plat := reportPlatform(env.System)
	assemble := func() (findings.Report, engine.Summary) {
		rep, sum := engine.Assemble(run, got, Version, plat, start, time.Now())
		rep.Discovered = discovered
		return rep, sum
	}
	report, summary := assemble()
	during("publishing", run)
	duringAudit("publishing", ctx)
	_, err = guard.Publish(report)
	if errors.Is(err, store.ErrNotComplete) {
		got.Aborted = true // the run ended while the report was being written
		report, summary = assemble()
		_, err = guard.Publish(report)
	}
	// The summary and exit code describe what was actually published: the
	// storage may cut an oversized report down.
	var published store.Result
	if err == nil {
		published, err = guard.InspectPublished()
		if err == nil && !published.Published {
			err = fmt.Errorf("published report does not verify: %s", published.Reason)
		}
	}
	if err == nil && published.Report != nil {
		if len(publishedHook) > 0 && publishedHook[0] != nil {
			publishedHook[0](published)
		}
		p := published.Report
		summary = engine.Summary{Execution: p.Execution, Outcome: p.Outcome, Coverage: p.Coverage}
	}
	policy := report.Policy
	code := engine.ExitCode(summary, got.Findings, policy, got.Internal)

	if err != nil {
		say("no verified report was written: %s", err)
		return ExitInternal
	}
	if settings.Reporting.Confidential {
		out.Line("execution: %s", summary.Execution)
		out.Line("outcome: %s", summary.Outcome)
		out.Line("coverage: %s, %d of %d applicable checks conclusive", summary.Coverage.Status, summary.Coverage.Conclusive, summary.Coverage.Applicable)
	} else {
		printSummary(out, run, summary, summaryResults(got, err, published))
		exceptionWarnings(out, exceptions)
	}
	// Of what was found, not of what an oversized report had room for.
	if !settings.Reporting.Confidential {
		for _, id := range exceptions.Unused(got.Findings) {
			out.Line("exception %s was not applied to any finding", id)
		}
	}
	reportName := "report.json"
	if settings.Reporting.Confidential {
		reportName += ".enc"
	}
	out.Line("report %s", filepath.Join(root, run.RunID(), reportName))
	out.Line("report digest sha256 %s", published.Digest)
	code = maybeWriteAuditHTML(settings.Reporting.Formats, root, run.RunID(), published.Report, out, say, code)
	out.Line("Exit status reflects the configured policy. It does not mean the target is secure.")
	return code
}

// persistInventory marks an unsuccessful or uncertain publication as an
// internal failure so the assessment cannot be reported as complete.
func persistInventory(root string, discovered []findings.DiscoveredAsset, got *engine.Results,
	appendInventory func(string, []findings.DiscoveredAsset) (inventory.File, bool, error)) error {
	_, _, err := appendInventory(root, discovered)
	if err != nil {
		got.Internal = true
	}
	return err
}

// warnRoot says so when built-in checks run as root. External scanners are
// refused as root by the sandbox, so active and repository runs are not warned.
func warnRoot(env Env, activity string, warn func(string, ...any)) {
	euid := env.Geteuid
	if euid == nil {
		euid = os.Geteuid
	}
	if activity == "active" || activity == "repository" || euid() != 0 {
		return
	}
	warn("warning: running as root; the built-in checks do not need it, so use an unprivileged account")
}

// watchSignals makes the first signal cancel the run and the second end the
// process, which leaves no report. The returned function stops watching.
func watchSignals(env Env, cancel context.CancelFunc, say func(string, ...any)) func() {
	if env.Signals == nil {
		return func() {}
	}
	signals, unsubscribe := env.Signals()
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		defer func() { _ = recover() }() // a panic here must not become exit 2
		var first os.Signal
		for {
			select {
			case <-done:
				return
			case s := <-signals:
				if first != nil {
					if env.Exit != nil {
						env.Exit(engine.ExitIncomplete)
					}
					return
				}
				first = s
				cancel()
				say("cancelling: writing an incomplete report; signal again to stop at once")
			}
		}
	}()
	return func() {
		unsubscribe()
		close(done)
		<-stopped
	}
}

func printSummary(out *output.Sink, run *authz.Run, s engine.Summary, got engine.Results) {
	out.Line("execution: %s", s.Execution)
	out.Line("outcome: %s", s.Outcome)
	out.Line("coverage: %s, %d of %d applicable checks conclusive", s.Coverage.Status, s.Coverage.Conclusive, s.Coverage.Applicable)
	coverage(out, run)
	for _, c := range got.Checks {
		if len(c.RegionsExcluded) > 0 {
			out.Line("regions NOT assessed (%s): %s", c.ID, strings.Join(c.RegionsExcluded, ", "))
		}
	}
	counts := map[string]int{}
	for _, c := range got.Checks {
		key := string(c.State)
		if c.Reason != "" {
			key += " " + c.Reason
		}
		counts[key]++
	}
	for _, key := range slices.Sorted(maps.Keys(counts)) {
		out.Line("checks %s: %d", key, counts[key])
	}
	out.Line("findings: %d, omitted: %d", len(got.Findings), got.Omitted.Findings)
	if got.Omitted.Evidence > 0 {
		out.Line("evidence items omitted: %d", got.Omitted.Evidence)
	}
	accepted := 0
	for _, f := range got.Findings {
		if f.Acceptance != nil {
			accepted++
		}
	}
	out.Line("accepted: %d", accepted)
	for _, o := range got.Omitted.ByCheck {
		out.Line("omitted %s %s: %d", o.CheckID, o.Severity, o.Count)
	}
}

func openFailureCode(run *authz.Run, err error) int {
	if rerr := run.Check(); rerr != nil {
		if errors.Is(rerr, authz.ErrInternal) {
			return ExitInternal
		}
		return ExitUnauthorized
	}
	if errors.Is(err, store.ErrWrite) || errors.Is(err, store.ErrReplaced) || errors.Is(err, store.ErrRunID) {
		return ExitInternal
	}
	return ExitUnmet
}

func reportPlatform(sys platform.System) string {
	goos, goarch := sys.GOOS, sys.GOARCH
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return goos + "/" + goarch
}

func summaryResults(got engine.Results, err error, published store.Result) engine.Results {
	if err == nil && published.Report != nil {
		got.Checks = published.Report.Checks
		got.Findings = published.Report.Findings
		got.Omitted = published.Report.Omitted
	}
	return got
}
