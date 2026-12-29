package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/umairmd385/infraguard/internal/collect"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/output"
	htmlreport "github.com/umairmd385/infraguard/internal/report"
	"github.com/umairmd385/infraguard/internal/scan"
)

// scanSeverities are the severities of a finding, most severe first.
var scanSeverities = []string{"critical", "high", "medium", "low", "info"}

// scanMinRatio is the coverage a scan needs; there is no configuration to
// lower or raise it, and zero would loosen the gate.
const scanMinRatio = 0.8

// scanFlags is a parsed scan command line.
type scanFlags struct {
	kinds                                                 []scan.Kind
	snapshot, context, account, host, out, format, failOn string
	all, allowLive, unsafeLegacy                          bool
	showScript                                            scan.Kind
}

// parseScanFlags reads "scan KIND... [--context NAME]", "scan KIND --snapshot
// FILE", each with [--fail-on SEVERITY] [--all] [--out DIR] [--format FORMAT],
// or "scan --show-script KIND".
func parseScanFlags(args []string) (scanFlags, bool) {
	var f scanFlags
	var show string
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		var into *string
		switch name {
		case "--snapshot":
			into = &f.snapshot
		case "--context":
			into = &f.context
		case "--account":
			into = &f.account
		case "--host":
			into = &f.host
		case "--fail-on":
			into = &f.failOn
		case "--out":
			into = &f.out
		case "--format":
			into = &f.format
		case "--show-script":
			into = &show
		case "--all":
			if inline || f.all {
				return scanFlags{}, false
			}
			f.all = true
			continue
		case "--allow-live-collection":
			if inline || f.allowLive {
				return scanFlags{}, false
			}
			f.allowLive = true
			continue
		case "--unsafe-legacy-collection":
			if inline || f.unsafeLegacy {
				return scanFlags{}, false
			}
			f.unsafeLegacy = true
			continue
		default:
			k := scan.Kind(args[i])
			if !scanKind(k) || slices.Contains(f.kinds, k) {
				return scanFlags{}, false
			}
			f.kinds = append(f.kinds, k)
			continue
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if value == "" || *into != "" {
			return scanFlags{}, false
		}
		*into = value
	}
	if show != "" { // prints a script and does nothing else
		f.showScript = scan.Kind(show)
		ok := scanKind(f.showScript) && len(f.kinds) == 0 && !f.all &&
			f.snapshot == "" && f.context == "" && f.account == "" && f.host == "" && !f.allowLive && !f.unsafeLegacy && f.failOn == "" && f.out == "" && f.format == ""
		return f, ok
	}
	if f.failOn == "" {
		f.failOn = "high"
	}
	if f.format == "" {
		f.format = "text"
	}
	ok := len(f.kinds) > 0 && (f.snapshot == "" || len(f.kinds) == 1 && f.context == "") &&
		(f.context == "" || slices.Contains(f.kinds, scan.K8s)) &&
		(f.account == "" || slices.Contains(f.kinds, scan.AWS)) &&
		(f.host == "" || slices.Contains(f.kinds, scan.Host)) &&
		(f.snapshot == "" || !f.allowLive && !f.unsafeLegacy && f.account == "" && f.host == "") &&
		(f.format == "text" || f.format == "json") &&
		(f.failOn == "never" || slices.Contains(scanSeverities, f.failOn))
	return f, ok
}

func scanKind(k scan.Kind) bool { return k == scan.K8s || k == scan.AWS || k == scan.Host }

// scanned is one kind after collection: a judged snapshot, or why there is none.
type scanned struct {
	kind       scan.Kind
	result     scan.Result
	start, end time.Time
	err        error
}

// notJudged marks a snapshot that was collected and then refused.
type notJudged struct{ error }

// runScan judges a saved snapshot or collects and judges each explicitly
// authorized target. Live collection does not use the audit run store.
func runScan(f scanFlags, env Env, stdout io.Writer, out, diag *output.Sink) int {
	if f.showScript != "" {
		script, err := collect.Script(f.showScript)
		if err == nil {
			_, err = stdout.Write(script)
		}
		if err != nil {
			diag.Line("internal error: output could not be written")
			return ExitInternal
		}
		return ExitOK
	}
	if f.snapshot == "" {
		if err := authorizeCollection(f, env); err != nil {
			diag.Line("refusing live collection: %s; use --snapshot for offline assessment or audit for recorded authorization", err)
			return ExitUnauthorized
		}
		diag.Line("WARNING: legacy collection uses local tools and credentials outside the network guard; no approval is recorded")
		return renderScans(f, env, collectScans(f, env, out, diag), stdout, out, diag)
	}
	raw, err := readSnapshot(f.snapshot)
	if err != nil {
		diag.Line("cannot read the snapshot: %s", err)
		return ExitInvalid
	}
	start := time.Now()
	r, err := scan.Judge(f.kinds[0], raw)
	if err != nil {
		diag.Line("%s", err)
		return ExitInvalid
	}
	return renderScans(f, env, []scanned{{kind: r.Kind, result: r, start: start, end: time.Now()}}, stdout, out, diag)
}

// authorizeCollection checks every requested target before any collector starts.
// This is an operator acknowledgement and target binding, not an audit grant.
func authorizeCollection(f scanFlags, env Env) error {
	if !f.unsafeLegacy {
		return errors.New("legacy collectors are outside the network guard; pass --unsafe-legacy-collection to acknowledge this compatibility mode, or use audit with a pinned Kubernetes connection")
	}
	if !f.allowLive {
		return errors.New("pass --allow-live-collection only for targets you are authorized to assess")
	}
	if slices.Contains(f.kinds, scan.K8s) && (f.context == "" || len(f.context) > 1024 || strings.HasPrefix(f.context, "-") || strings.ContainsFunc(f.context, unicode.IsControl)) {
		return errors.New("give an explicit, valid Kubernetes --context NAME")
	}
	if slices.Contains(f.kinds, scan.AWS) && (len(f.account) != 12 || strings.Trim(f.account, "0123456789") != "") {
		return errors.New("give the authorized 12-digit AWS account with --account ID")
	}
	if slices.Contains(f.kinds, scan.Host) {
		if f.host == "" || env.Hostname == nil {
			return errors.New("give the local machine name with --host NAME")
		}
		name, err := env.Hostname()
		if err != nil || !strings.EqualFold(name, f.host) {
			return errors.New("--host does not match the local machine name")
		}
	}
	return nil
}

// collectScans collects and judges every kind. A signal stops the collectors and
// the kinds that are left; it is waited for, so that they can clean up.
func collectScans(f scanFlags, env Env, out, diag *output.Sink) []scanned {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The collectors' warnings and the signal watcher write at the same time.
	warnings := &warningWriter{sink: diag}
	defer watchCollection(env, cancel, warnings)()
	// As JSON, stdout holds the reports and nothing else.
	progress := out
	if f.format == "json" {
		progress = output.New(warnings)
	}

	o := collect.Options{Stderr: warnings}
	if env.Environ != nil {
		o.Environ = env.Environ()
	}
	if env.Getwd != nil {
		o.Dir, _ = env.Getwd() // unknown: relative paths stay relative to this process
	}
	all := make([]scanned, 0, len(f.kinds))
	for _, k := range f.kinds {
		s := scanned{kind: k}
		if ctx.Err() != nil {
			s.err = errors.New("cancelled")
		} else {
			s.start = time.Now()
			s.result, s.err = collectScan(ctx, k, f, o, env, progress)
			s.end = time.Now()
		}
		all = append(all, s)
	}
	return all
}

// collectScan says what is about to be read, reads it and judges it.
func collectScan(ctx context.Context, k scan.Kind, f scanFlags, o collect.Options, env Env, out *output.Sink) (scan.Result, error) {
	switch k {
	case scan.K8s:
		// The name is kubeconfig text: kubectl gets it as it is, out cleans it.
		o.KubeContext, o.Target = f.context, scan.Name(f.context)
		out.Line("Reading: kubernetes context %s", f.context)
	case scan.AWS:
		o.Account = f.account
		out.Line("Reading: AWS account %s", f.account)
	case scan.Host:
		name := ""
		if env.Hostname != nil {
			name, _ = env.Hostname()
		}
		o.Target = scan.Name(name)
		out.Line("Reading: host %s", cmp.Or(name, o.Target))
	}
	snapshot := env.Collect
	if snapshot == nil {
		snapshot = collect.Snapshot
	}
	raw, err := snapshot(ctx, k, o)
	if err != nil {
		// Whatever came back is not the whole of it.
		if errors.Is(err, context.DeadlineExceeded) {
			err = timedOut(k)
		}
		return scan.Result{}, err
	}
	r, err := scan.Judge(k, raw)
	if err != nil {
		return scan.Result{}, notJudged{err}
	}
	if k == scan.AWS && r.Target != f.account {
		return scan.Result{}, notJudged{errors.New("snapshot account does not match authorized account")}
	}
	if k != scan.AWS && r.Target != o.Target {
		return scan.Result{}, notJudged{errors.New("snapshot target does not match selected target")}
	}
	return r, nil
}

// timedOut says in plain words that a collection hit its time limit.
func timedOut(k scan.Kind) error {
	hint := ""
	if k == scan.AWS {
		hint = "; INFRAGUARD_AWS_REGIONS narrows the regions read"
	}
	return fmt.Errorf("%w: stopped after %d minutes%s", collect.ErrFailed, int(collect.Deadline.Minutes()), hint)
}

// watchCollection makes a signal cancel the collection. Further signals are
// taken and ignored: the collectors run in their own session, so ending this
// process now would leave them running and their files behind.
func watchCollection(env Env, cancel context.CancelFunc, warnings io.Writer) func() {
	if env.ScanSignals == nil {
		return func() {}
	}
	signals, unsubscribe := env.ScanSignals()
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		defer func() { _ = recover() }() // a panic here must not become exit 2
		cancelled := false
		for {
			select {
			case <-done:
				return
			case <-signals:
				if !cancelled {
					cancelled = true
					cancel()
					fmt.Fprintln(warnings, "cancelling: stopping the collectors")
				}
			}
		}
	}()
	return func() {
		unsubscribe()
		close(done)
		<-stopped
	}
}

// warningWriter passes whole lines to the sink, one writer at a time.
type warningWriter struct {
	mu   sync.Mutex
	sink *output.Sink
}

func (w *warningWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sink.Line("%s", strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// scanExits are the exit codes of a scan of several kinds, the one that wins
// first. A kind that was not collected counts as ExitUnmet.
var scanExits = []int{engine.ExitInternal, engine.ExitFindings, ExitUnmet, engine.ExitIncomplete, engine.ExitInsufficient, engine.ExitOK}

// worseExit returns whichever of two exit codes wins.
func worseExit(a, b int) int {
	if slices.Index(scanExits, b) < slices.Index(scanExits, a) {
		return b
	}
	return a
}

// renderScans prints every kind, then what connects them, and saves or prints
// the reports that were asked for. As JSON the text goes to diag instead.
func renderScans(f scanFlags, env Env, all []scanned, stdout io.Writer, out, diag *output.Sink) int {
	asJSON := f.format == "json"
	if asJSON {
		out = diag
	}
	exit := engine.ExitOK
	reports := []findings.Report{} // every judged kind; "[]" as JSON, not null
	printable := []findings.Report{}
	var judged []scan.Kind
	unread := false
	for i, one := range all {
		if i > 0 {
			out.Line("")
		}
		code := ExitUnmet
		if one.err != nil {
			unread = true
			what := "not collected"
			if errors.As(one.err, &notJudged{}) {
				what = "not judged"
			}
			out.Line("NOT CHECKED  %s: %s: %s", one.kind, what, one.err)
		} else {
			r := one.result
			rep, s := quickReport(r, Version, reportPlatform(env.System), one.start, one.end, f.failOn)
			renderScan(out, r, s, f.all)
			code = engine.ExitCode(s, rep.Findings, rep.Policy, r.Internal)
			unread = unread || r.Omitted.Findings > 0 || slices.ContainsFunc(r.Checks, notChecked) ||
				slices.ContainsFunc(r.Checks, narrowed)
			reports = append(reports, rep)
			judged = append(judged, one.kind)
			if f.out != "" || asJSON {
				// A report that does not hold together is not handed on.
				if err := rep.Validate(); err != nil {
					diag.Line("internal error: the %s report is invalid and was not written", r.Kind)
					code = worseExit(code, ExitInternal)
				} else {
					printable = append(printable, rep)
					if f.out != "" {
						out.Line("")
						compareScan(f.out, r, rep, out) // before this run is saved beside it
						if !saveScan(f.out, r, rep, out, diag) {
							code = worseExit(code, ExitInternal)
						}
					}
				}
			}
		}
		exit = worseExit(exit, code)
	}
	if len(all) > 1 {
		out.Line("")
		if len(judged) < 2 {
			out.Line("NOT CHECKED  attack paths: fewer than two kinds were read")
		} else {
			printScanAnalysis(out, judged, htmlreport.AnalyzeAttackPaths(reports))
			if unread {
				out.Line("Not everything was read: a missing chain is not an absent risk.")
			}
		}
	}
	if len(judged) > 0 {
		out.Line("%s", htmlreport.QuickScanNotice)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(printable); err != nil {
			diag.Line("internal error: output could not be written")
			return worseExit(exit, ExitInternal)
		}
	}
	return exit
}

func printScanAnalysis(out *output.Sink, kinds []scan.Kind, a htmlreport.AttackPathAnalysis) {
	names := make([]string, len(kinds))
	for i, k := range kinds {
		names[i] = string(k)
	}
	out.Line("Attack paths across %s: %d", strings.Join(names, ", "), len(a.Chains))
	// "scan --format json" prints reports, not chains, so the hint of
	// printAnalysis would not lead to the full list here.
	more := len(a.Chokepoints) - maxChokepoints
	a.Chokepoints = a.Chokepoints[:min(len(a.Chokepoints), maxChokepoints)]
	printAnalysis(out, a)
	if more > 0 {
		out.Line("... %d more chokepoints omitted (save with --out DIR and run correlate --format json for the full list)", more)
	}
}

// readSnapshot reads at most one byte more than the largest snapshot, which the
// parser then refuses. The file is the user's own, wherever it lies.
func readSnapshot(path string) ([]byte, error) {
	file, err := openSnapshot(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return nil, pe.Err // the path is not repeated
		}
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("snapshot must be a regular file")
	}
	if info.Size() > infra.MaxSnapshot {
		return nil, errors.New("snapshot exceeds size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(file, infra.MaxSnapshot+1))
	if len(raw) > infra.MaxSnapshot {
		return nil, errors.New("snapshot exceeds size limit")
	}
	return raw, err
}

func notChecked(c findings.Check) bool { return !c.Conclusive() }

// narrowed reports whether c left out regions the account has enabled.
func narrowed(c findings.Check) bool { return len(c.RegionsExcluded) > 0 }

// maxScanObjects is how many objects of one problem a scan lists without --all.
const maxScanObjects = 5

// renderScan prints the findings by problem, then what was not checked. Unless
// all is set, only the objects and fix of critical, high and medium problems
// outside the platform are listed, and at most maxScanObjects of each.
func renderScan(out *output.Sink, r scan.Result, s engine.Summary, all bool) {
	collected := ""
	if _, err := time.Parse(time.RFC3339, r.CollectedAt); err == nil {
		collected = " (collected " + r.CollectedAt + ")"
	}
	out.Line("Scanned: %s %s%s", r.Kind, r.Target, collected)
	out.Line("")

	left, urgentLeft := map[string]map[string]int{}, false
	for _, o := range r.Omitted.ByCheck {
		if left[o.CheckID] == nil {
			left[o.CheckID] = map[string]int{}
		}
		left[o.CheckID][o.Severity] += o.Count
		urgentLeft = urgentLeft || o.Severity == "critical" || o.Severity == "high"
	}
	var collapsed bool
	if r.Kind == scan.K8s && !all {
		collapsed = printK8sSummary(out, r.Findings, urgentLeft)
	} else {
		collapsed = printProblems(out, r.Kind, groupFindings(r.Findings), all, urgentLeft)
	}

	other := r.Omitted.Findings // those no check line below accounts for
	unread := 0
	for _, c := range r.Checks {
		if notChecked(c) {
			why := cmp.Or(c.Reason, string(c.State))
			if c.ID == "k8s.escalation" && r.PowersUnrecorded {
				why += " (the snapshot records no permissions; collect again)"
			}
			out.Line("NOT CHECKED  %s: %s", c.ID, why)
		}
		if narrowed(c) {
			out.Line("NOT CHECKED  %s: regions left out: %s", c.ID, strings.Join(c.RegionsExcluded, ", "))
		}
		n := 0
		for _, count := range left[c.ID] {
			n += count
		}
		if n > 0 {
			out.Line("NOT CHECKED  %s: %s %s left out by a limit", c.ID, severityCounts(left[c.ID]), plural(n, "finding"))
			other -= n
		}
		if notChecked(c) || narrowed(c) || n > 0 {
			unread++ // a check counts once
		}
	}
	if other > 0 {
		out.Line("%d other %s left out by a limit", other, plural(other, "finding"))
	}
	if n := r.Omitted.Evidence; n > 0 {
		out.Line("%d pieces of evidence were left out: there was too much", n)
	}
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	out.Line("Findings, platform included: %s · %d %s not checked",
		cmp.Or(severityCounts(counts), "no findings"), unread, plural(unread, "area"))
	switch {
	case collapsed && r.Kind == scan.K8s:
		out.Line("Details and fixes: --all · Full report: --out DIR")
	case collapsed:
		out.Line("Every object: --all · Full report: --out DIR")
	}
	if s.Execution == "aborted" {
		out.Line("The scan failed internally; do not rely on this result.")
	}
}

// plural is noun, with an s unless there is exactly one.
func plural(n int, noun string) string {
	if n == 1 {
		return noun
	}
	return noun + "s"
}

// severityCounts is "1 high, 2 low", most severe first and without zeros.
func severityCounts(counts map[string]int) string {
	var parts []string
	for _, severity := range scanSeverities {
		if n := counts[severity]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, severity))
		}
	}
	return strings.Join(parts, ", ")
}

// urgent reports whether a problem of this severity is listed in full.
func urgent(severity string) bool {
	return severity == "critical" || severity == "high" || severity == "medium"
}

// printProblems prints the problems in the order of groupFindings, and reports
// whether it left anything for --all to show. urgentLeft says that a limit left
// out critical or high findings, which belongs beside what to fix first.
func printProblems(out *output.Sink, kind scan.Kind, problems []problem, all, urgentLeft bool) (collapsed bool) {
	const leftOut = "critical or high findings were left out (see NOT CHECKED)"
	first, total, platform := map[string]int{}, 0, false
	for _, p := range problems {
		switch {
		case p.platform:
			platform = true
		case urgent(p.severity):
			first[p.severity]++
			total++
		}
	}
	// Without a kind these are the leftovers of the short view, which has no
	// "fix first" of its own.
	if total > 0 && kind != "" {
		line := "Fix first: " + severityCounts(first) + " problems"
		if total == 1 {
			line = strings.TrimSuffix(line, "s")
		}
		if kind == scan.K8s {
			line += " in your workloads"
		}
		if platform {
			line += " · platform components listed separately"
		}
		if urgentLeft {
			line += " · " + leftOut
		}
		out.Line("%s", line)
		out.Line("")
	} else if urgentLeft {
		out.Line("C%s", leftOut[1:])
		out.Line("")
	}
	if len(problems) == 0 {
		return false
	}
	// The two sections of a k8s scan; no other kind has platform problems.
	section, wasFull := "", false
	for i, p := range problems {
		full := all || !p.platform && urgent(p.severity)
		switch {
		case p.platform && section != "platform":
			if i > 0 {
				out.Line("")
			}
			section = "platform"
			out.Line("PLATFORM COMPONENTS (kube-system and Kubernetes' own namespaces)")
		case !p.platform && section == "" && kind == scan.K8s:
			section = "workloads"
			out.Line("YOUR WORKLOADS")
			out.Line("")
		case i > 0 && (full || wasFull):
			out.Line("")
		}
		wasFull = full
		printProblem(out, p, full, all)
		if !p.unnamed && (!full && len(p.objects) > 0 || !all && len(p.objects) > maxScanObjects) {
			collapsed = true
		}
	}
	out.Line("")
	return collapsed
}

// printProblem prints one line for a problem and, when full, its objects and
// fix. Without --all only the first maxScanObjects objects are listed.
func printProblem(out *output.Sink, p problem, full, all bool) {
	line := fmt.Sprintf("%-8s  %-50s %5d", strings.ToUpper(p.severity), p.title, p.count)
	if !full {
		if p.unnamed && len(p.objects) > 0 {
			line += "  " + strings.Join(p.objects, " ")
		}
		out.Line("%s", line)
		return
	}
	out.Line("%s", line)
	shown := p.objects
	if !all {
		shown = shown[:min(len(shown), maxScanObjects)]
	}
	for _, o := range shown {
		// Only a path's object has more lines: its steps.
		name, steps, _ := strings.Cut(o, "\n")
		out.Line("          %s", name)
		if steps != "" {
			for _, s := range strings.Split(steps, "\n") {
				out.Line("            → %s", s)
			}
		}
	}
	if n := len(p.objects) - len(shown); n > 0 {
		out.Line("          +%d more", n)
	}
	out.Line("          Fix: %s", p.fix)
}
