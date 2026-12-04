// Package cli implements the M1-A commands of CLI-SPECIFICATION.
package cli

import (
	"errors"
	"io"
	"runtime"
	"runtime/debug"
	"strings"

	"example.invalid/infraguard/internal/config"
	"example.invalid/infraguard/internal/output"
	"example.invalid/infraguard/internal/platform"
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
	Load      func(path string) (*config.Config, error)
}

const usage = "usage: infraguard version | validate --config FILE | doctor | help"

// command is a parsed command line.
type command struct{ name, config string }

// parse inspects arguments only, so usage errors precede every other refusal.
func parse(args []string) (command, bool) {
	if len(args) == 0 {
		return command{}, false
	}
	c := command{name: args[0]}
	switch c.name {
	case "validate":
		path, ok := configFlag(args[1:])
		c.config = path
		return c, ok
	case "version", "doctor", "help", "--help":
		return c, len(args) == 1
	}
	return c, false
}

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
	c, ok := parse(args)
	if !ok {
		diag.Line("invalid command or arguments")
		diag.Line(usage)
		return ExitInvalid
	}
	if err := platform.CheckEnv(env.LookupEnv); err != nil {
		diag.Line("refusing to start: %s", err)
		return ExitUnmet
	}
	switch c.name {
	case "validate":
		// version and help are portable; reading files is not (ADR-0009).
		if err := platform.Supported(env.System.GOOS, env.System.GOARCH); err != nil {
			diag.Line("refusing to validate: %s", err)
			return ExitUnmet
		}
		return validate(c.config, out, diag, env)
	case "version":
		version(out)
	case "doctor":
		return doctor(out, env)
	default:
		out.Line(usage)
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

func validate(path string, out, diag *output.Sink, env Env) int {
	c, err := env.Load(path)
	if err != nil {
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
	out.Line("configuration valid: activity=%s network=%s domains=%d cidrs=%d modules=%s",
		c.Assessment.Activity, c.Assessment.Network, len(c.Scope.Domains), len(c.Scope.CIDRs),
		strings.Join(c.Assessment.Modules, ","))
	out.Line("Checked: syntax, schema, limits and the form of names and addresses.")
	out.Line("Not checked: grants, system resolver, DNS, reachability, destination policy.")
	out.Line("No assessment was performed; this build cannot perform one.")
	return ExitOK
}

func version(out *output.Sink) {
	revision, modified := "unknown", ""
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch {
			case s.Key == "vcs.revision":
				revision = s.Value
			case s.Key == "vcs.modified" && s.Value == "true":
				modified = " (modified)"
			}
		}
	}
	out.Line("infraguard %s revision=%s%s %s %s/%s", Version, revision, modified,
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
	out.Line("external dependencies: none declared, none executed")
	out.Line("scope: probes ran in a temporary directory only")
	out.Line("not qualified: the report output filesystem (M1-E), scanner sandbox (M3-S)")
	if !platform.Passed(results) {
		return ExitUnmet
	}
	return ExitOK
}
