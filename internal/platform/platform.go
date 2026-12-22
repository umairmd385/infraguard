// Package platform refuses hosts that cannot provide the required controls
// (ADR-0009, PLATFORM-SUPPORT). There is no weaker fallback.
package platform

import (
	"errors"
	"runtime"
)

// System is the host being probed; tests replace its functions.
type System struct {
	GOOS, GOARCH    string
	Openat2         func() error
	RenameNoReplace func() error
	FileModes       func() error
}

// Result is one probe outcome.
type Result struct {
	Name   string
	OK     bool
	Detail string
}

// Host describes the running machine.
func Host() System {
	return System{
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		Openat2: probeOpenat2, RenameNoReplace: probeRename, FileModes: probeModes,
	}
}

// Supported reports whether the operating system and architecture are supported.
func Supported(goos, goarch string) error {
	if goos != "linux" || (goarch != "amd64" && goarch != "arm64") {
		return errors.New("only linux/amd64 and linux/arm64 are supported")
	}
	return nil
}

// Probe runs the checks. On an unsupported platform nothing else is probed.
func Probe(s System) []Result {
	if err := Supported(s.GOOS, s.GOARCH); err != nil {
		return []Result{{Name: "platform", Detail: err.Error()}}
	}
	results := []Result{{Name: "platform", OK: true, Detail: s.GOOS + "/" + s.GOARCH}}
	for _, p := range []struct {
		name string
		run  func() error
	}{
		{"openat2 without symlinks", s.Openat2},
		{"rename without replace", s.RenameNoReplace},
		{"file ownership and mode", s.FileModes},
	} {
		r := Result{Name: p.name, Detail: "probe unavailable"}
		if p.run != nil {
			if err := p.run(); err != nil {
				r.Detail = err.Error()
			} else {
				r.OK, r.Detail = true, "available"
			}
		}
		results = append(results, r)
	}
	return results
}

// Passed is true only if there are results and all succeeded.
func Passed(results []Result) bool {
	for _, r := range results {
		if !r.OK {
			return false
		}
	}
	return len(results) > 0
}

// CheckEnv refuses environment variables that alter Go runtime/TLS behaviour
// (SAFETY-CONTRACT, boundary B7). SSL_CERT_FILE and SSL_CERT_DIR are ignored
// because netguard verifies certificates only against its own pinned CA
// bundle snapshot and never uses Go's system cert pool. Values are never reported.
func CheckEnv(lookup func(string) (string, bool)) error {
	for _, name := range []string{"GODEBUG"} {
		if _, set := lookup(name); set {
			return errors.New("environment variable " + name + " must not be set")
		}
	}
	return nil
}
