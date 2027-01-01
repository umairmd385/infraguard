// Package cli implements the infraguard commands (docs/reference/CLI-REFERENCE.md).
package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/collect"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/planner"
	"github.com/umairmd385/infraguard/internal/platform"
	"github.com/umairmd385/infraguard/internal/protection"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/sandbox"
	"github.com/umairmd385/infraguard/internal/scan"
	infrascripts "github.com/umairmd385/infraguard/scripts/infra"
)

// Exit codes used by this build.
const (
	ExitOK           = 0
	ExitInternal     = 1
	ExitInvalid      = 2
	ExitUnauthorized = 3
	ExitUnmet        = 6
)

// Version is set at build time with -ldflags "-X ...cli.Version=v".
var Version = "dev"

// Env is what the commands need from the host.
type Env struct {
	LookupEnv func(string) (string, bool)
	System    platform.System
	Open      func(context.Context, string, authz.Clock) (*authz.Run, error)
	Clock     authz.Clock
	// Signals subscribes to the signals that cancel an audit, and Exit ends
	// the process on the second one. Both may be absent.
	Signals func() (<-chan os.Signal, func())
	Exit    func(int)
	// Hostname and HasDocker are what init may learn about this machine.
	Hostname   func() (string, error)
	HasDocker  func() bool
	Executable func() (string, error) // the binary run.sh calls by default
	Getwd      func() (string, error) // where init puts a workspace by default
	// The rest is for a live scan. Environ is the environment the collectors
	// are given and ScanSignals the signals that stop them, hang-ups included.
	// Collect and KubeContext are nil outside tests: internal/collect.
	Environ     func() []string
	ScanSignals func() (<-chan os.Signal, func())
	Collect     func(context.Context, scan.Kind, collect.Options) ([]byte, error)
	KubeContext func(context.Context, collect.Options) (string, error)
	// Geteuid, Scanners and ScannerDirs are nil outside tests: the process's
	// own UID, the embedded manifest and the usual binary directories.
	Geteuid     func() int
	Scanners    func() (sandbox.Manifest, error)
	ScannerDirs []string
}

const usage = "usage: infraguard COMMAND [flags]; for all commands run: infraguard help"

// command is a parsed command line.
type command struct {
	name, config, input, format, topic, prev, curr, dir, runID, verify string
	// rules
	ruleID, ruleProvider string
	signKey, trustedKey  string
	reports              []string
	shell                string
	offline              offlineFlags
	noExceptions         bool // audit only
	init                 initFlags
	scan                 scanFlags
	protect              protectFlags
	vault                vaultFlags
}

// parse inspects arguments only, so usage errors precede every other refusal.
func parse(args []string) (command, bool) {
	if len(args) == 0 {
		return command{}, false
	}
	c := command{name: args[0]}
	switch c.name {
	case "validate", "plan", "audit", "report", "correlate", "diff", "history", "sbom", "anchor", "version", "doctor", "init", "discover-script", "completion", "uninstall", "scan", "protect", "rules", "assess", "policy", "compliance", "vault":
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			c.topic = c.name
			c.name = "help"
			return c, true
		}
	}
	switch c.name {
	case "validate", "plan", "audit":
		rest := args[1:]
		if i := slices.Index(rest, "--no-exceptions"); c.name == "audit" && i >= 0 {
			c.noExceptions, rest = true, slices.Delete(slices.Clone(rest), i, i+1)
		}
		path, ok := configFlag(rest)
		c.config = path
		return c, ok
	case "init":
		f, ok := parseInitFlags(args[1:])
		c.init = f
		return c, ok
	case "scan":
		f, ok := parseScanFlags(args[1:])
		c.scan = f
		return c, ok
	case "assess":
		f, ok := parseOffline(args[1:])
		c.offline = f
		return c, ok
	case "protect":
		f, ok := parseProtect(args[1:])
		c.protect = f
		return c, ok
	case "vault":
		f, ok := parseVault(args[1:])
		c.vault = f
		return c, ok
	case "policy":
		if len(args) == 4 && args[1] == "validate" && args[2] == "--file" && args[3] != "" && !strings.HasPrefix(args[3], "--") {
			c.input = args[3]
			return c, true
		}
		return c, false
	case "compliance":
		c.format = "text"
		if len(args) == 1 {
			return c, true
		}
		if len(args) == 3 && args[1] == "--format" && slices.Contains([]string{"text", "json"}, args[2]) {
			c.format = args[2]
			return c, true
		}
		return c, false
	case "rules":
		return c, parseRules(&c, args[1:])
	case "report":
		in, fmtName, ok := parseReportFlags(args[1:])
		c.input, c.format = in, fmtName
		return c, ok
	case "correlate":
		paths, fmtName, ok := parseCorrelateFlags(args[1:])
		c.reports, c.format = paths, fmtName
		return c, ok
	case "diff":
		p, cur, fmtName, ok := parseDiffFlags(args[1:])
		c.prev, c.curr, c.format = p, cur, fmtName
		return c, ok
	case "history":
		d, fmtName, ok := parseHistoryFlags(args[1:])
		c.dir, c.format = d, fmtName
		return c, ok
	case "sbom":
		return c, len(args) == 1
	case "anchor":
		f, ok := parseAnchorFlags(args[1:])
		c.dir, c.runID, c.verify, c.signKey, c.trustedKey = f.dir, f.runID, f.verify, f.signKey, f.trustedKey
		return c, ok
	case "version", "doctor", "discover-script", "uninstall":
		return c, len(args) == 1
	case "completion":
		if len(args) == 2 && slices.Contains(shells, args[1]) {
			c.shell = args[1]
			return c, true
		}
	case "help", "--help", "-h":
		if len(args) == 1 {
			return c, true
		}
		if len(args) == 2 && args[0] == "help" {
			if _, ok := findCommandDoc(args[1]); ok {
				c.topic = args[1]
				return c, true
			}
		}
	}
	return c, false
}

// during is called around output generation so that tests can end the run at
// those moments.
var during = func(string, *authz.Run) {}

// duringAudit is called with the assessment context at the same points as
// during, so that tests can wait for a cancellation instead of sleeping.
var duringAudit = func(string, context.Context) {}

// inCheck is called where a check runs outside the supervisor, so that tests can
// make one fail there.
var inCheck = func(string) {}

// Run executes one command and returns the process exit code. A result that
// could not be delivered is never reported as success.
func Run(args []string, stdout, stderr io.Writer, env Env) (code int) {
	out, diag := output.New(stdout), output.New(stderr)
	defer func() {
		// The panic value may contain input, so it is not printed.
		if recover() != nil {
			diag.Line("internal error (code panic)")
			code = ExitInternal
		}
		// Other failures keep their own code.
		if code == ExitOK && out.Err() != nil {
			diag.Line("internal error: output could not be written")
			code = ExitInternal
		}
	}()
	var keyPath string
	var vaultPath string
	if len(args) > 0 && slices.Contains([]string{"report", "diff", "history", "correlate", "anchor"}, args[0]) {
		var valid bool
		args, vaultPath, valid = extractDecryptVault(args)
		if !valid {
			diag.Line("invalid --decrypt-vault argument")
			return ExitInvalid
		}
		args, keyPath, valid = extractDecryptKey(args)
		if !valid || keyPath != "" && vaultPath != "" {
			diag.Line("invalid --decrypt-key argument")
			return ExitInvalid
		}
	}
	var decryptKeys [][]byte
	if keyPath != "" {
		raw, err := safefile.ReadSecret(keyPath, 256)
		if err != nil {
			diag.Line("cannot read private decryption key")
			return ExitInvalid
		}
		key, err := protection.ParseKey(raw)
		clear(raw)
		if err != nil {
			diag.Line("invalid decryption key")
			return ExitInvalid
		}
		decryptKeys = append(decryptKeys, key)
	}
	if vaultPath != "" {
		var err error
		decryptKeys, err = protection.VaultKeys(vaultPath)
		if err != nil {
			diag.Line("cannot open private decryption vault")
			return ExitInvalid
		}
	}
	defer func() {
		for _, key := range decryptKeys {
			clear(key)
		}
	}()
	c, ok := parse(args)
	if !ok {
		diag.Line("invalid command or arguments")
		if len(args) > 0 {
			if near := suggest(args[0]); near != "" && near != args[0] {
				diag.Line("did you mean: infraguard %s", near)
				diag.Line("for all commands run: infraguard help")
				return ExitInvalid
			}
		}
		if len(args) > 0 {
			if doc, known := findCommandDoc(args[0]); known {
				diag.Line("usage: %s", doc.Synopsis)
				diag.Line("for details run: infraguard help %s", doc.Name)
				return ExitInvalid
			}
		}
		diag.Line(usage)
		return ExitInvalid
	}
	if env.LookupEnv == nil {
		diag.Line("refusing to start: environment lookup is unavailable")
		return ExitUnmet
	}
	if err := platform.CheckEnv(env.LookupEnv); err != nil {
		diag.Line("refusing to start: %s", err)
		return ExitUnmet
	}
	switch c.name {
	case "validate", "plan", "audit":
		// version and help are portable; reading files is not (ADR-0009).
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to %s: %s", c.name, err)
			return ExitUnmet
		}
		authorized, err := env.Open(context.Background(), c.config, env.Clock)
		if err != nil {
			return refusal(diag, err)
		}
		defer authorized.Cancel()
		if c.name == "audit" {
			exceptions := authorized.Exceptions()
			if c.noExceptions { // the file was still loaded and verified
				exceptions = findings.ExceptionSet{}
				diag.Line("exceptions: not applied (--no-exceptions)")
			}
			return audit(authorized, exceptions, env, out, diag)
		}
		return report(c.name, authorized, out, diag)
	case "init":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to init: %s", err)
			return ExitUnmet
		}
		return runInit(c.init, env, out, diag)
	case "scan":
		return runScan(c.scan, env, output.Document(stdout), out, diag)
	case "assess":
		if c.offline.livePlan != "" {
			return runUnifiedLive(c.offline, env, out, diag)
		}
		return runOffline(c.offline, output.Document(stdout), diag)
	case "vault":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to manage vault: %s", err)
			return ExitUnmet
		}
		return runVault(c.vault, out, diag)
	case "report":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to report: %s", err)
			return ExitUnmet
		}
		return runReport(c.input, c.format, output.Document(stdout), diag, decryptKeys...)
	case "correlate":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to correlate: %s", err)
			return ExitUnmet
		}
		return runCorrelate(c.reports, c.format, output.Document(stdout), diag, decryptKeys...)
	case "diff":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to diff: %s", err)
			return ExitUnmet
		}
		return runDiff(c.prev, c.curr, c.format, output.Document(stdout), diag, decryptKeys...)
	case "history":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to read history: %s", err)
			return ExitUnmet
		}
		return runHistory(c.dir, c.format, output.Document(stdout), diag, decryptKeys...)
	case "sbom":
		return runSBOM(output.Document(stdout), diag)
	case "anchor":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to anchor: %s", err)
			return ExitUnmet
		}
		return runAnchor(anchorFlags{c.dir, c.runID, c.verify, c.signKey, c.trustedKey}, output.Document(stdout), diag, decryptKeys...)
	case "protect":
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to protect: %s", err)
			return ExitUnmet
		}
		return runProtect(c.protect, diag)
	case "policy":
		return runPolicy(c.input, output.Document(stdout), diag)
	case "compliance":
		return runCompliance(c.format, output.Document(stdout), diag)
	case "rules":
		return runRules(c, output.Document(stdout), diag)
	case "version":
		version(out)
	case "discover-script":
		return discoverScript(output.Document(stdout), diag)
	case "completion":
		return completion(c.shell, output.Document(stdout), diag)
	case "doctor":
		return doctor(out, env)
	case "uninstall":
		return uninstall(env, out, diag)
	default:
		renderHelp(out, c.topic)
	}
	return ExitOK
}

// report produces the whole output first and releases it only if the run is
// still valid afterwards. A run cannot come back once ended, so success here
// means it was live for the entire time the output was being produced.
func report(name string, run *authz.Run, out, diag *output.Sink) int {
	var held bytes.Buffer
	during("before-output", run)
	if name == "plan" {
		plan(output.New(&held), run)
	} else {
		validate(output.New(&held), run)
	}
	during("after-output", run)
	// The last point-in-time check: expiry, clock and every file.
	if err := run.Check(); err != nil {
		diag.Line("authorization: no longer valid when the output was complete: %s", err)
		return ExitUnauthorized
	}
	for _, line := range strings.Split(strings.TrimSuffix(held.String(), "\n"), "\n") {
		out.Line("%s", line)
	}
	return ExitOK
}

func configFlag(args []string) (string, bool) {
	var path string
	switch {
	case len(args) == 2 && args[0] == "--config":
		path = args[1]
	case len(args) == 1:
		path, _ = strings.CutPrefix(args[0], "--config=")
		if path == args[0] {
			return "", false
		}
	}
	return path, path != ""
}

func refusal(diag *output.Sink, err error) int {
	diag.Line("%s", err)
	var e *config.Error
	if errors.As(err, &e) {
		switch e.Kind {
		case config.Invalid:
			return ExitInvalid
		case config.Unauthorized:
			return ExitUnauthorized
		case config.Unsupported:
			return ExitUnmet
		}
	}
	return ExitInternal
}

// status states exactly what was and was not established.
func status(out *output.Sink, run *authz.Run) {
	if end, ok := run.NotAfter(); ok {
		out.Line("authorization: offline grant checks passed for %s, valid until %s",
			run.GrantID(), end.Format(time.RFC3339))
		out.Line("Checked offline: grant schema, window, revocation, coverage and document digest.")
		out.Line("The tool cannot tell whether the approval or the approver is genuine.")
	} else {
		out.Line("authorization: no grant required; permission rests on your declared scope")
	}
	out.Line("This describes one point in time and does not authorize a later run.")
	out.Line("Not verified: domain control, destination addresses, resolver, reachability.")
}

// coverage keeps a limited selection from reading as a full assessment.
func coverage(out *output.Sink, run *authz.Run) {
	if missing := planner.Unselected(run); len(missing) > 0 {
		out.Line("coverage: LIMITED selection: %s; NOT assessed: %s",
			strings.Join(run.Modules(), ","), strings.Join(missing, ","))
		return
	}
	switch run.Activity() {
	case "passive":
		out.Line("coverage: passive discovery modules; this is not comprehensive infrastructure coverage")
		return
	case "active":
		out.Line("coverage: all four active modules; this is not comprehensive infrastructure coverage")
		return
	case "repository":
		out.Line("coverage: offline repository scanning module; this is not comprehensive infrastructure coverage")
		return
	case "cloud":
		out.Line("coverage: all four AWS cloud posture modules; this is not comprehensive infrastructure coverage")
		return
	case "kubernetes":
		out.Line("coverage: all three Kubernetes posture modules; this is not comprehensive infrastructure coverage")
		return
	case "host":
		out.Line("coverage: all three Docker and host posture modules; this is not comprehensive infrastructure coverage")
		return
	}
	out.Line("coverage: all four baseline modules; this is not comprehensive infrastructure coverage")
}

// exceptionWarnings lists the exceptions that no longer apply or soon will not.
func exceptionWarnings(out *output.Sink, set findings.ExceptionSet) {
	for _, w := range set.Warnings() {
		out.Line("warning: %s", w)
	}
}

func validate(out *output.Sink, run *authz.Run) {
	out.Line("configuration valid: activity=%s network=%s domains=%d cidrs=%d modules=%s",
		run.Activity(), run.Network(), len(run.Domains()), len(run.CIDRs()), strings.Join(run.Modules(), ","))
	status(out, run)
	coverage(out, run)
	exceptionWarnings(out, run.Exceptions())
	out.Line("Not checked: the report directory; audit checks it before it starts.")
	out.Line("No assessment was performed; validate checks configuration offline only.")
}

func plan(out *output.Sink, s *authz.Run) {
	p := planner.Build(s)
	c := s.Settings()
	a := c.Assessment
	out.Line("PLAN ONLY: nothing was contacted and no name was resolved")
	out.Line("project %s environment %s", c.Project.Name, c.Project.Environment)
	out.Line("run activity=%s network=%s modules=%s", s.Activity(), s.Network(), strings.Join(s.Modules(), ","))
	status(out, s)
	coverage(out, s)
	exceptionWarnings(out, s.Exceptions())
	digests := s.Digests()
	for _, name := range []string{"config", "grants", "document", "exceptions"} {
		if d, ok := digests[name]; ok {
			out.Line("digest %s %s", name, d)
		}
	}
	for _, d := range s.Domains() {
		out.Line("target domain %s", d)
	}
	for _, r := range s.CIDRs() {
		out.Line("target range %s", r)
	}
	for _, rp := range s.Repositories() {
		out.Line("target repository %s", rp)
	}
	for _, acc := range s.Accounts() {
		out.Line("target account %s", acc)
	}
	for _, cl := range s.Clusters() {
		out.Line("target cluster %s", cl)
	}
	for _, h := range s.Hosts() {
		out.Line("target host %s", h)
	}
	for _, d := range s.ExcludedDomains() {
		out.Line("excluded domain %s", d)
	}
	for _, r := range s.ExcludedCIDRs() {
		out.Line("excluded range %s", r)
	}
	for _, d := range s.Domains() {
		if selectors := c.Scope.DKIMSelectors[d]; len(selectors) > 0 {
			out.Line("dkim %s %s", d, strings.Join(selectors, ","))
		}
	}
	for _, check := range p.Checks {
		mandatory := "optional"
		if check.Mandatory {
			mandatory = "mandatory"
		}
		out.Line("check %s %s %s", check.ID, check.Target, mandatory)
	}
	out.Line("limit concurrency=%d max_targets=%d retries=%d dns_retries=%d",
		a.Concurrency, a.MaxTargets, a.Retries, a.DNSRetries)
	out.Line("limit tcp_per_second=%d per_target=%d http_per_second=%d per_target=%d dns_per_second=%d",
		a.TCPPerSecond, a.PerTargetTCPPerSecond, a.HTTPPerSecond, a.PerTargetHTTPPerSecond, a.DNSPerSecond)
	out.Line("limit operation_timeout=%s check_timeout=%s dns_timeout=%s", a.OperationTimeout, a.CheckTimeout, a.DNSTimeout)
	out.Line("limit run_timeout=%s follow_redirects=false", a.RunTimeout)
	out.Line("policy fail_on=%s min_confidence=%s min_conclusive_ratio=%g",
		c.Policy.FailOn, c.Policy.FailOnMinConfidence, c.Policy.MinConclusiveRatio)
	if c.Resolver.IsValid() {
		out.Line("resolver configured %s", c.Resolver)
	}
	out.Line("report directory %s formats=%s", c.Reporting.OutputDirectory, strings.Join(c.Reporting.Formats, ","))
	if c.ShodanKeyEnv != "" {
		out.Line("secret variable name configured for shodan: %s", c.ShodanKeyEnv)
	}
	for _, b := range p.Blockers {
		out.Line("blocker %s", b)
	}
}

// discoverScript prints the embedded discovery script for the user to read or
// to pipe to bash. The binary runs nothing.
func discoverScript(stdout io.Writer, diag *output.Sink) int {
	script, err := infrascripts.Collectors.ReadFile("discover.sh")
	if err == nil {
		_, err = stdout.Write(script)
	}
	if err != nil {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	return ExitOK
}

// versionName is the release tag the build was given. "go install ...@vX.Y.Z"
// gives none, so the module version stands in; a checkout stays "dev".
func versionName(built, module string, fromCheckout bool) string {
	if built == "dev" && !fromCheckout && module != "" && module != "(devel)" {
		return module
	}
	return built
}

func version(out *output.Sink) {
	revision, modified, name := "unknown", "", Version
	if info, ok := debug.ReadBuildInfo(); ok {
		fromCheckout := slices.ContainsFunc(info.Settings, func(s debug.BuildSetting) bool { return s.Key == "vcs.revision" })
		name = versionName(Version, info.Main.Version, fromCheckout)
		for _, s := range info.Settings {
			switch {
			case s.Key == "vcs.revision":
				revision = s.Value
			case s.Key == "vcs.modified" && s.Value == "true":
				modified = " (modified)"
			}
		}
	}
	out.Line("infraguard %s revision=%s%s %s %s/%s", name, revision, modified,
		runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func doctor(out *output.Sink, env Env) int {
	results := platform.Probe(env.System)
	for _, r := range results {
		status := "FAIL"
		if r.OK {
			status = "ok"
		}
		out.Line("%-4s %s: %s", status, r.Name, r.Detail)
	}
	scanners := doctorScanners(out, env)
	out.Line("scope: probes ran in a temporary directory only; no scanner was executed")
	out.Line("not qualified by doctor: report output filesystem (checked when a run is created), scanner sandbox (M3-S)")
	if !platform.Passed(results) || !scanners {
		return ExitUnmet
	}
	return ExitOK
}

// doctorScanners verifies the binary of every manifest entry without running
// it, and reports false if an enabled one fails.
func doctorScanners(out *output.Sink, env Env) bool {
	load := env.Scanners
	if load == nil {
		load = sandbox.EmbeddedManifest
	}
	m, err := load()
	if err != nil {
		out.Line("FAIL scanner manifest: %s", err)
		return false
	}
	health := sandbox.Inspect(m, env.ScannerDirs)
	switch {
	case len(m.Entries) == 0:
		out.Line("scanners: the embedded manifest is empty; no external scanner can run in this build")
	case len(health) == 0:
		out.Line("scanners: the manifest has no entry for this platform")
	}
	passed := true
	for _, h := range health {
		status, note := "ok", ""
		switch {
		case !h.Entry.Enabled:
			status, note = "off", " (disabled)"
		case h.Entry.Optional && h.Status == "missing":
			status, note = "off", " (optional; not installed)"
		case h.Status != "ok":
			status, passed = "FAIL", false
		}
		if h.Detail != "" {
			note += ": " + h.Detail
		}
		out.Line("%-4s scanner %s %s: %s%s", status, h.Entry.Name, h.Entry.Version, h.Status, note)
	}
	return passed
}
