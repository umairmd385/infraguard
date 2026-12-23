package active

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/sandbox"
)

// scan is what Nuclei v3.11.1 prints for one URL: a line per template that did
// not match, a line per match, and statistics on standard error.
type scan struct {
	url    string
	lines  []map[string]any
	stats  map[string]string
	exit   int
	stderr string // replaces the statistics
}

func cleanScan(url string) *scan {
	s := &scan{url: url, stats: map[string]string{"errors": "0", "templates": "13",
		"requests": strconv.Itoa(requestsPerURL()), "total": strconv.Itoa(requestsPerURL())}}
	// In a fixed order: a case that drops the first line must not drop, at random,
	// the one another step matched.
	for _, id := range slices.Sorted(maps.Keys(pinnedTemplates)) {
		s.lines = append(s.lines, map[string]any{"template-id": id, "url": url, "matcher-status": false,
			"info": map[string]any{"name": "REMOTE TEXT", "severity": "critical"}})
	}
	return s
}

func (s *scan) line(id string) map[string]any {
	for _, l := range s.lines {
		if l["template-id"] == id {
			return l
		}
	}
	panic(id)
}

func (s *scan) match(id, path string) *scan {
	l := s.line(id)
	l["matcher-status"], l["matched-at"] = true, s.url+path
	return s
}

func (s *scan) result() sandbox.Result {
	var out strings.Builder
	for _, l := range s.lines {
		b, _ := json.Marshal(l)
		out.Write(append(b, '\n'))
	}
	errText := s.stderr
	if errText == "" {
		b, _ := json.Marshal(s.stats)
		errText = "[ERR] Could not read nuclei-ignore file\n" + string(b) + "\n[INF] Scan completed.\n"
	}
	return sandbox.Result{ExitCode: s.exit, Stdout: []byte(out.String()), Stderr: []byte(errText)}
}

// fakeNuclei answers each run for the URL it is given.
type fakeNuclei struct {
	t     *testing.T
	edit  func(*scan)
	err   func(url string) error
	specs []sandbox.Spec
}

func (f *fakeNuclei) Run(_ context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	f.specs = append(f.specs, spec)
	url := spec.DataArgs[0]
	if entries, err := os.ReadDir(spec.InputDir); err != nil || len(entries) != 13 {
		f.t.Errorf("input directory: %d %v", len(entries), err)
	}
	if f.err != nil {
		if err := f.err(url); err != nil {
			return sandbox.Result{}, err
		}
	}
	s := cleanScan(url)
	if f.edit != nil {
		f.edit(s)
	}
	return s.result(), nil
}

// enableNuclei stands in for a verified binary.
func enableNuclei(t *testing.T) {
	old := findBinary
	findBinary = func(string, []string) (sandbox.Entry, string, string) {
		return sandbox.Entry{Name: "nuclei"}, "/usr/local/bin/nuclei", "enabled"
	}
	t.Cleanup(func() { findBinary = old })
}

func vulnRequest(f *fakeNuclei, ports ...uint16) Request {
	return Request{CheckID: "active.vuln-check", Target: "app.example.com", ScanTarget: "203.0.113.7",
		AssetKind: "domain", ResolvedIPs: []string{"203.0.113.7"}, GrantedActivities: []string{"vuln-check-reviewed"},
		GrantPorts: ports, EgressSocket: "/run/egress.sock", Runner: f, Rate: 5, Timeout: 2 * time.Minute}
}

func TestNucleiCommandLineIsFixed(t *testing.T) {
	enableNuclei(t)
	f := &fakeNuclei{t: t}
	out := Run(context.Background(), vulnRequest(f, 8443, 443))
	if out.Check.State != findings.Pass || out.Check.Completeness != findings.Complete || len(out.Findings) != 0 {
		t.Fatalf("%+v %+v", out.Check, out.Findings)
	}
	if !out.Check.ValidObservations() || !slices.ContainsFunc(out.Check.Observations, func(o findings.Observation) bool {
		return o.ID == "nuclei-templates:sha256:"+templateSetDigest()
	}) {
		t.Fatalf("the template set is not recorded: %+v", out.Check.Observations)
	}
	if len(f.specs) != 2 {
		t.Fatalf("%d runs", len(f.specs))
	}
	for i, url := range []string{"https://203.0.113.7:443", "https://203.0.113.7:8443"} {
		spec := f.specs[i]
		want := "-t /input -pt http -duc -ni -dr -dut -nh -pi -p @PROXY@ -jsonl -ms -omit-raw -omit-template -nc " +
			"-c 1 -bs 1 -pc 1 -retries 0 -stats -sj -nmhe -H|User-Agent: InfraGuard|-rl 5 " +
			"-sni app.example.com -H|Host: app.example.com|-u"
		got := strings.Join(spec.Flags, " ")
		for _, h := range []string{"User-Agent: InfraGuard", "Host: app.example.com"} {
			got = strings.Replace(got, "-H "+h+" ", "-H|"+h+"|", 1)
		}
		if got != want {
			t.Errorf("flags\n got %s\nwant %s", got, want)
		}
		if !slices.Equal(spec.DataArgs, []string{url}) {
			t.Errorf("data %q, want %s", spec.DataArgs, url)
		}
		if spec.Timeout <= 0 || spec.Timeout > sandbox.MaxTimeout || spec.InputDir == "" {
			t.Errorf("timeout %s input %q", spec.Timeout, spec.InputDir)
		}
		if _, bridge, err := spec.EgressCapability.Validate(true); err != nil || !bridge {
			t.Errorf("no loopback bridge: %v", err)
		}
	}
	if _, err := os.Stat(f.specs[0].InputDir); !os.IsNotExist(err) {
		t.Errorf("templates left behind: %v", err)
	}
}

func TestSingleAddressAndIPv6Targets(t *testing.T) {
	enableNuclei(t)
	for target, url := range map[string]string{
		"203.0.113.9/32":  "https://203.0.113.9:443",
		"2001:db8::9/128": "https://[2001:db8::9]:443",
	} {
		f := &fakeNuclei{t: t}
		req := vulnRequest(f, 443)
		req.Target, req.ScanTarget, req.AssetKind, req.ResolvedIPs = target, "", "cidr", nil
		out := Run(context.Background(), req)
		if out.Check.State != findings.Pass || len(f.specs) != 1 || f.specs[0].DataArgs[0] != url {
			t.Fatalf("%s: %+v %+v", target, out.Check, f.specs)
		}
		if slices.Contains(f.specs[0].Flags, "-sni") || strings.Contains(strings.Join(f.specs[0].Flags, " "), "Host:") {
			t.Errorf("%s: a name for an address target: %q", target, f.specs[0].Flags)
		}
	}
}

func TestWhatCannotBeScannedIsSkippedBeforeAnyTraffic(t *testing.T) {
	enableNuclei(t)
	for name, c := range map[string]struct {
		edit   func(*Request)
		reason string
	}{
		"a range":         {func(r *Request) { r.Target, r.ScanTarget = "203.0.113.0/24", "" }, "range_not_supported"},
		"plain HTTP only": {func(r *Request) { r.GrantPorts = []uint16{80, 8080} }, "http_ports_not_scanned"},
		"default rate":    {func(r *Request) { r.Rate = 1 }, "rate_or_timeout_too_low"},
		"default timeout": {func(r *Request) { r.Timeout = 30 * time.Second; r.Rate = 2 }, "rate_or_timeout_too_low"},
		"too many ports":  {func(r *Request) { r.GrantPorts = []uint16{443, 444, 445, 446, 447} }, "rate_or_timeout_too_low"},
		"no rate at all":  {func(r *Request) { r.Rate = 0 }, "rate_or_timeout_too_low"},
	} {
		f := &fakeNuclei{t: t}
		req := vulnRequest(f, 443)
		c.edit(&req)
		out, ready := Preflight(req)
		if ready || out.Check.State != findings.Skipped || out.Check.Reason != c.reason {
			t.Errorf("%s: %v %s %q", name, ready, out.Check.State, out.Check.Reason)
		}
		if got := Run(context.Background(), req); got.Check.Reason != c.reason || len(f.specs) != 0 {
			t.Errorf("%s: run %+v", name, got.Check)
		}
	}
	// A name without a verified address is never scanned by its name.
	f := &fakeNuclei{t: t}
	req := vulnRequest(f, 443)
	req.ScanTarget = ""
	if out := Run(context.Background(), req); out.Check.State != findings.Error || len(f.specs) != 0 {
		t.Errorf("no address: %+v", out.Check)
	}
}

func TestHTTPPortsOfATargetAreReportedAsNotScanned(t *testing.T) {
	enableNuclei(t)
	f := &fakeNuclei{t: t}
	out := Run(context.Background(), vulnRequest(f, 80, 443))
	if out.Check.State != findings.Unknown || out.Check.Completeness != findings.Partial ||
		out.Check.Reason != "http_ports_not_scanned" || !out.Check.ValidObservations() {
		t.Fatalf("%+v", out.Check)
	}
	if len(f.specs) != 1 || f.specs[0].DataArgs[0] != "https://203.0.113.7:443" {
		t.Fatalf("runs %+v", f.specs)
	}
}

func TestMatchesBecomeFindingsFromThePinnedTable(t *testing.T) {
	enableNuclei(t)
	f := &fakeNuclei{t: t, edit: func(s *scan) {
		s.match("laravel-env", "/.env.dev").match("server-status", "")
		// A template with several requests prints a line per match.
		second := map[string]any{"template-id": "laravel-env", "url": s.url, "matcher-status": true, "matched-at": s.url + "/.env"}
		odd := map[string]any{"template-id": "git-config", "url": s.url, "matcher-status": true, "matched-at": "https://evil/\x1b[2J"}
		s.lines = append(s.lines, second, odd)
		// A match may end a template early.
		s.stats["requests"] = strconv.Itoa(requestsPerURL() + 1)
	}}
	out := Run(context.Background(), vulnRequest(f, 443))
	if out.Check.State != findings.Warning || out.Check.Completeness != findings.Complete || !out.Check.ValidObservations() {
		t.Fatalf("%+v", out.Check)
	}
	got := map[string]string{}
	for _, fd := range out.Findings {
		got[fd.Key] = string(fd.Severity) + "|" + fd.Confidence + "|" + fd.Title
	}
	want := map[string]string{
		"nuclei:443:laravel-env":   "high|medium|Laravel - Sensitive Information Disclosure (port 443): /.env, /.env.dev",
		"nuclei:443:server-status": "info|medium|Server Status Panel - Detect (port 443)",
		"nuclei:443:git-config":    "medium|medium|Git Configuration - Detect (port 443)",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("\n got %v\nwant %v", got, want)
	}
}

// Silence is not a result, and a request that failed looks to Nuclei like one
// that did not match.
func TestAnUnfinishedScanNeverPasses(t *testing.T) {
	enableNuclei(t)
	for name, edit := range map[string]func(*scan){
		"an error line":                        func(s *scan) { s.line("git-config")["error"] = "Bad Gateway" },
		"a missing template":                   func(s *scan) { s.lines = s.lines[1:] },
		"a failed request":                     func(s *scan) { s.stats["errors"] = "1" },
		"a template not run":                   func(s *scan) { s.stats["templates"] = "12" },
		"too few requests":                     func(s *scan) { s.stats["requests"] = "126" },
		"a smaller total":                      func(s *scan) { s.stats["total"], s.stats["requests"] = "126", "126" },
		"no statistics":                        func(s *scan) { s.stderr = "[INF] Scan completed.\n" },
		"empty statistics":                     func(s *scan) { s.stderr = "{}\n" },
		"another error where a name is needed": func(s *scan) { s.line("laravel-env")["error"] = "EOF" },
		"a name needed where none should be": func(s *scan) {
			s.line("git-config")["error"] = "stop execution due to unresolved variables"
		},
	} {
		out := Run(context.Background(), vulnRequest(&fakeNuclei{t: t, edit: edit}, 443))
		if out.Check.State != findings.Unknown || out.Check.Completeness != findings.Partial ||
			out.Check.Reason != "scan_incomplete" || !out.Check.ValidObservations() {
			t.Errorf("%s: %+v", name, out.Check)
		}
		// With a match as well, it is a warning that says it is partial.
		out = Run(context.Background(), vulnRequest(&fakeNuclei{t: t, edit: func(s *scan) {
			s.match("debug-vars", "/debug/vars")
			edit(s)
		}}, 443))
		if out.Check.State != findings.Warning || out.Check.Completeness != findings.Partial || len(out.Findings) != 1 {
			t.Errorf("%s with a match: %+v", name, out.Check)
		}
	}

	// The paths built from a domain name cannot be requested of an address, and
	// Nuclei says so on the template's line. That is not a failure.
	out := Run(context.Background(), vulnRequest(&fakeNuclei{t: t, edit: func(s *scan) {
		s.line("laravel-env")["error"] = "stop execution due to unresolved variables"
	}}, 443))
	if out.Check.State != findings.Pass {
		t.Errorf("unresolved names: %+v", out.Check)
	}
}

// A template that stops at its first match sends no more, and Nuclei counts only
// what it sent. That allowance is made for matched templates of that kind only.
func TestAMatchThatStopsATemplateLowersTheRequestFloor(t *testing.T) {
	enableNuclei(t)
	floor := requestsPerURL() - (pinnedTemplates["swagger-api"].requests - 1)
	for sent, want := range map[int]string{floor: findings.Complete, floor - 1: findings.Partial} {
		out := Run(context.Background(), vulnRequest(&fakeNuclei{t: t, edit: func(s *scan) {
			s.match("swagger-api", "/v2/api-docs").match("laravel-env", "/.env")
			s.stats["requests"] = strconv.Itoa(sent)
		}}, 443))
		if out.Check.State != findings.Warning || out.Check.Completeness != want {
			t.Errorf("%d requests: %+v", sent, out.Check)
		}
	}
}

func TestBrokenScannerRunsAreErrors(t *testing.T) {
	enableNuclei(t)
	for name, edit := range map[string]func(*scan){
		"exit status": func(s *scan) { s.exit = 1 },
		"nothing":     func(s *scan) { s.lines = nil },
		"everything failed": func(s *scan) {
			for _, l := range s.lines {
				l["error"] = "Bad Gateway"
			}
		},
		"unknown template":  func(s *scan) { s.lines[0]["template-id"] = "cve-2000-1" },
		"another url":       func(s *scan) { s.lines[0]["url"] = "https://198.51.100.1:443" },
		"no matcher status": func(s *scan) { delete(s.lines[0], "matcher-status") },
	} {
		out := Run(context.Background(), vulnRequest(&fakeNuclei{t: t, edit: edit}, 443))
		if out.Check.State != findings.Error || len(out.Findings) != 0 {
			t.Errorf("%s: %+v %+v", name, out.Check, out.Findings)
		}
	}
	for name, c := range map[string]struct {
		err    error
		state  findings.State
		reason string
	}{
		"canary":  {sandbox.ErrCanary, findings.Skipped, "sandbox_canary_failed"},
		"flood":   {sandbox.ErrOutputLimit, findings.Error, "scanner_limit_reached"},
		"refused": {errors.New("boom"), findings.Error, "failed"},
	} {
		out := Run(context.Background(), vulnRequest(&fakeNuclei{t: t, err: func(string) error { return c.err }}, 443))
		if out.Check.State != c.state || out.Check.Reason != c.reason {
			t.Errorf("%s: %+v", name, out.Check)
		}
	}
	// The second port fails: the first is still reported, and nothing passes.
	out := Run(context.Background(), vulnRequest(&fakeNuclei{t: t, err: func(url string) error {
		if strings.HasSuffix(url, ":8443") {
			return errors.New("boom")
		}
		return nil
	}}, 443, 8443))
	if out.Check.State != findings.Unknown || out.Check.Completeness != findings.Partial {
		t.Errorf("second port: %+v", out.Check)
	}
}

func FuzzNucleiOutput(f *testing.F) {
	s := cleanScan("https://203.0.113.7:443").match("git-config", "/.git/config")
	res := s.result()
	f.Add(res.Stdout, res.Stderr)
	f.Add([]byte("{}\n"), []byte("{\"requests\":\"x\"}"))
	f.Fuzz(func(t *testing.T, stdout, stderr []byte) {
		r, err := parseNucleiRun("https://203.0.113.7:443", stdout, stderr)
		if err != nil {
			return
		}
		for id := range r.matches {
			if _, ok := pinnedTemplates[id]; !ok {
				t.Fatalf("finding for %q", id)
			}
		}
	})
}

// MaxPorts is what init allows: that many must be planned and one more not.
func TestMaxPortsMatchesThePlan(t *testing.T) {
	n := MaxPorts(5, 2*time.Minute)
	if n != 4 {
		t.Fatalf("MaxPorts = %d", n)
	}
	for extra, want := range map[int]findings.State{0: "", 1: findings.Skipped} {
		ports := make([]uint16, n+extra)
		for i := range ports {
			ports[i] = uint16(1000 + i)
		}
		_, state, reason := planScan(Request{Target: "app.example.com", ScanTarget: "10.0.0.1", GrantPorts: ports, Rate: 5, Timeout: 2 * time.Minute})
		if state != want {
			t.Errorf("%d ports: %q %s", len(ports), state, reason)
		}
	}
	if MaxPorts(0, time.Minute) != 0 {
		t.Error("no rate, no ports")
	}
}
