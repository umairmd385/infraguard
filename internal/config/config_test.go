package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/output"
)

const minimal = `version: 1
project: {name: example-audit, environment: production}
scope:
  domains: [example.com]
assessment:
  activity: baseline
  network: public
  modules: [dns, email, tls, http]
`

func TestConfidentialReportingRequiresKeyAndNoHTML(t *testing.T) {
	for _, reporting := range []string{
		"reporting: {confidential: true}",
		"reporting: {confidential: true, encryption_key_file: keys/key, formats: [json, html]}",
	} {
		if _, err := Parse([]byte(minimal + reporting + "\n")); err == nil {
			t.Fatalf("accepted %s", reporting)
		}
	}
	c, err := Parse([]byte(minimal + "reporting: {confidential: true, encryption_key_file: keys/key, formats: [json]}\n"))
	if err != nil || !c.Reporting.Confidential {
		t.Fatalf("%v %v", c, err)
	}
}

// with replaces old in the minimal config, or appends when old is empty.
func with(old, new string) string {
	if old == "" {
		return minimal + new + "\n"
	}
	if !strings.Contains(minimal, old) {
		panic("test setup: " + old)
	}
	return strings.Replace(minimal, old, new, 1)
}

func assess(line string) string {
	return with("  network: public\n", "  network: public\n  "+line+"\n")
}

func kindOf(t *testing.T, doc string) (Kind, error) {
	t.Helper()
	_, err := Parse([]byte(doc))
	var e *Error
	if err == nil {
		return OK, nil
	}
	if !errors.As(err, &e) {
		t.Fatalf("untyped error %v", err)
	}
	return e.Kind, err
}

func expect(t *testing.T, want Kind, cases map[string]string) {
	t.Helper()
	for name, doc := range cases {
		if got, err := kindOf(t, doc); got != want {
			t.Errorf("%s: kind = %v (%v), want %v", name, got, err, want)
		}
	}
}

func TestMinimalConfigAndDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Assessment
	want := Assessment{
		Activity: "baseline", Network: "public", Modules: []string{"dns", "email", "tls", "http"},
		Concurrency: 2, TCPPerSecond: 2, PerTargetTCPPerSecond: 1, HTTPPerSecond: 2,
		PerTargetHTTPPerSecond: 1, DNSPerSecond: 5, OperationTimeout: 10 * time.Second,
		RunTimeout: 15 * time.Minute, CheckTimeout: 30 * time.Second, DNSTimeout: 3 * time.Second,
		Retries: 0, DNSRetries: 1, MaxTargets: 100,
	}
	if fmt.Sprintf("%+v", a) != fmt.Sprintf("%+v", want) {
		t.Errorf("assessment defaults:\n got %+v\nwant %+v", a, want)
	}
	if c.Policy.FailOn != "high" || c.Policy.FailOnMinConfidence != "medium" || c.Policy.MinConclusiveRatio != 0.8 {
		t.Errorf("policy defaults: %+v", c.Policy)
	}
	if c.Reporting.OutputDirectory != "./reports" || len(c.Reporting.Formats) != 1 || c.Resolver.IsValid() {
		t.Errorf("other defaults: %+v %v", c.Reporting, c.Resolver)
	}
}

func TestSpecificationFixtures(t *testing.T) {
	expect(t, OK, map[string]string{
		"minimal":          minimal,
		"loopback 5353":    with("", `dns: {resolver: "127.0.0.1:5353"}`),
		"empty auth block": with("", `authorization: {grants_file: "", grant_id: ""}`),
		"ratio integer":    with("", "policy: {min_conclusive_ratio: 1}"),
		"cidr only":        with("domains: [example.com]", "cidrs: [192.0.2.0/28]\n  exclude_cidrs: []"),
		"private cidr":     with("domains: [example.com]", "domains: [example.com]\n  cidrs: [10.0.0.0/26]"),
		"dkim":             with("domains: [example.com]", "domains: [example.com]\n  dkim_selectors: {Example.com: [s1, google]}"),
	})
	over := map[string]string{
		"typo key":              with("network: public", "networks: public"),
		"zero concurrency":      assess("concurrency: 0"),
		"null concurrency":      assess("concurrency: null"),
		"duplicate key":         with("", "scope: {domains: [example.org]}"),
		"anchor":                with("domains: [example.com]", "domains: &d [example.com]"),
		"alias":                 with("domains: [example.com]", "domains: [&a example.com, *a]"),
		"two documents":         minimal + "---\n" + minimal,
		"duplicate canonical":   with("[example.com]", "[Example.com, example.com.]"),
		"numeric host":          with("[example.com]", `["2130706433"]`),
		"baseline offline":      with("network: public", "network: offline"),
		"destructive_tests":     with("", "destructive_tests: false"),
		"credential_testing":    assess("credential_testing: false"),
		"automatic_remediation": with("", "automatic_remediation: false"),
		"resolver aws":          with("", `dns: {resolver: "169.254.169.254"}`),
		"resolver azure":        with("", `dns: {resolver: "168.63.129.16:53"}`),
		"resolver 853":          with("", `dns: {resolver: "192.0.2.1:853"}`),
		"resolver hostname":     with("", `dns: {resolver: "dns.example.com"}`),
	}
	expect(t, Invalid, over)
	expect(t, Unauthorized, map[string]string{
		"private without grant": with("network: public", "network: private"),
	})
	// Naming a grant is well formed; package authz decides whether it authorizes.
	expect(t, OK, map[string]string{
		"private with grant": with("network: public", "network: private") + "authorization: {grants_file: grants.yaml, grant_id: GR-1}\n",
	})
}

func TestYAMLStrictness(t *testing.T) { // ADR-0005, AT-19
	deep := "x: " + strings.Repeat("[", 12) + strings.Repeat("]", 12)
	many := "x: [" + strings.Repeat("a,", 1001) + "a]"
	total := ""
	for i := 0; i < 11; i++ {
		total += fmt.Sprintf("k%d: [%sa]\n", i, strings.Repeat("a,", 999))
	}
	expect(t, Invalid, map[string]string{
		"empty":            "",
		"comment only":     "# nothing\n",
		"not a mapping":    "- a\n",
		"syntax":           "version: [1\n",
		"too deep":         deep,
		"too many items":   many,
		"too many total":   total,
		"long scalar":      with("example-audit", strings.Repeat("a", 4097)),
		"too large":        minimal + "#" + strings.Repeat("a", MaxBytes),
		"custom tag":       with("production", "!secret production"),
		"explicit tag":     with("production", "!!str production"),
		"binary tag":       with("production", "!!binary cHJvZA=="),
		"merge key":        with("", "policy: {<<: {fail_on: low}}"),
		"non-string key":   with("", "1: x"),
		"trailing doc":     minimal + "---\n",
		"nested duplicate": with("", "policy: {fail_on: low, fail_on: high}"),
	})
}

func TestTypesAreNotCoerced(t *testing.T) {
	expect(t, Invalid, map[string]string{
		"string version": with("version: 1", `version: "1"`),
		"int name":       with("name: example-audit", "name: 123"),
		"quoted int":     assess(`concurrency: "2"`),
		"float int":      assess("concurrency: 2.5"),
		"yes boolean":    assess("follow_redirects: yes"),
		"scalar list":    with("[example.com]", "example.com"),
		"date value":     with("environment: production", "environment: 2026-01-01"),
		"list as object": with("", "policy: [a]"),
		"NaN ratio":      with("", "policy: {min_conclusive_ratio: .nan}"),
		"bare duration":  assess("run_timeout: 15"),
		"null section":   with("", "policy:"),
		"null list item": with("[example.com]", "[example.com, ~]"),
		"huge integer":   assess("max_targets: 99999999999999999999"),
	})
}

func TestRequiredFields(t *testing.T) {
	cases := map[string]string{}
	for _, line := range []string{
		"version: 1\n", "project: {name: example-audit, environment: production}\n",
		"scope:\n  domains: [example.com]\n", "  activity: baseline\n", "  network: public\n",
		"  modules: [dns, email, tls, http]\n",
	} {
		cases["missing "+line] = with(line, "")
	}
	cases["missing name"] = with("name: example-audit, ", "")
	cases["missing environment"] = with(", environment: production", "")
	cases["empty modules"] = with("[dns, email, tls, http]", "[]")
	cases["empty scope"] = with("domains: [example.com]", "domains: []")
	cases["bad name"] = with("example-audit", "Example_Audit")
	cases["version 2"] = with("version: 1", "version: 2")
	expect(t, Invalid, cases)
}

func TestModulesActivitiesAndUnavailableFeatures(t *testing.T) { // AT-20
	provider := with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]",
		"  activity: passive\n  network: provider\n  modules: [dns]")
	expect(t, Invalid, map[string]string{
		"unknown module":       with("[dns, email, tls, http]", "[dns, nmap]"),
		"duplicate module":     with("[dns, email, tls, http]", "[dns, dns]"),
		"unknown activity":     with("activity: baseline", "activity: internal"),
		"cloud":                with("activity: baseline", "activity: cloud"),
		"unknown network":      with("network: public", "network: lan"),
		"passive":              provider,
		"passive no providers": with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]", "  activity: passive\n  network: provider\n  modules: [discovery]"),
		"passive unknown prov": with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]", "  activity: passive\n  network: provider\n  modules: [discovery]") + "passive: {providers: [virustotal]}\n",
		"passive dup prov":     with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]", "  activity: passive\n  network: provider\n  modules: [discovery]") + "passive: {providers: [shodan, shodan]}\n",
		"active":               with("activity: baseline", "activity: active"),
		"repository":           with("  activity: baseline\n  network: public", "  activity: repository\n  network: offline"),
		"redirects":            assess("follow_redirects: true"),
		"extra mandatory":      with("", "policy: {additional_mandatory_checks: [x]}"),
		"html format":          with("", "reporting: {formats: [html]}"),
		"empty formats":        with("", "reporting: {formats: []}"),
		"providers":            with("", "passive: {providers: [shodan]}"),
		"repositories":         with("domains: [example.com]", "domains: [example.com]\n  repositories: [./app]"),
		"unneeded grant":       with("", "authorization: {grants_file: g.yaml, grant_id: G}"),
		"half a grant":         with("network: public", "network: private") + "authorization: {grant_id: G}\n",
		"bad fail_on":          with("", "policy: {fail_on: severe}"),
		"bad confidence":       with("", "policy: {fail_on_min_confidence: none}"),
		"ratio above one":      with("", "policy: {min_conclusive_ratio: 1.1}"),
		"secret value":         with("", `secrets: {shodan_api_key_env: "abc-123"}`),
		"unknown nested key":   with("", "reporting: {upload: true}"),
	})
	deleteBadSpecial := strings.Replace(with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]",
		"  activity: passive\n  network: provider\n  modules: [discovery]")+"passive: {providers: [shodan]}\n",
		"domains: [example.com]", "domains: [app.local]", 1)
	expect(t, Invalid, map[string]string{
		"passive .local":     deleteBadSpecial,
		"passive .internal":  strings.Replace(deleteBadSpecial, "app.local", "host.internal", 1),
		"passive .home.arpa": strings.Replace(deleteBadSpecial, "app.local", "nas.home.arpa", 1),
	})
	validPassive := with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]",
		"  activity: passive\n  network: provider\n  modules: [discovery]") + "passive: {providers: [shodan, subfinder]}\n"
	cfg, err := Parse([]byte(validPassive))
	if err != nil {
		t.Fatalf("valid passive config rejected: %v", err)
	}
	if len(cfg.Passive.Providers) != 2 || cfg.Passive.Providers[0] != "shodan" {
		t.Fatalf("unexpected passive providers: %+v", cfg.Passive.Providers)
	}

	validActive := with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]",
		"  activity: active\n  network: public\n  modules: [port-scan, service-detection]") + "authorization: {grants_file: g.yaml, grant_id: G}\n"
	if acfg, err := Parse([]byte(validActive)); err != nil || len(acfg.Assessment.Modules) != 2 {
		t.Fatalf("valid active config rejected: %+v err=%v", acfg, err)
	}
	noGrantActive := with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]",
		"  activity: active\n  network: public\n  modules: [port-scan]")
	expect(t, Unauthorized, map[string]string{"active without grant": noGrantActive})

	validRepo := strings.Replace(with("  activity: baseline\n  network: public\n  modules: [dns, email, tls, http]",
		"  activity: repository\n  network: offline\n  modules: [repo-secrets]"),
		"domains: [example.com]", "repositories: [./app]", 1)
	if rcfg, err := Parse([]byte(validRepo)); err != nil || len(rcfg.Scope.Repositories) != 1 {
		t.Fatalf("valid repository config rejected: %+v err=%v", rcfg, err)
	}
	expect(t, Invalid, map[string]string{
		"repo traversal": strings.Replace(validRepo, "./app", "../app", 1),
	})
}

func TestScopeRules(t *testing.T) {
	scope := func(body string) string { return with("domains: [example.com]", body) }
	expect(t, Invalid, map[string]string{
		"host bits":           scope("cidrs: [192.0.2.1/24]"),
		"large public v4":     strings.Replace(assess("max_targets: 1000"), "domains: [example.com]", "cidrs: [192.0.0.0/23]", 1),
		"large public v6":     strings.Replace(assess("max_targets: 1000"), "domains: [example.com]", "cidrs: ['2001:db8::/119']", 1),
		"mapped prefix":       scope("cidrs: ['::ffff:192.0.2.0/120']"),
		"not a cidr":          scope("cidrs: [192.0.2.1]"),
		"duplicate cidr":      scope("cidrs: [192.0.2.0/24, 192.0.2.0/24]"),
		"over max targets":    scope("cidrs: [192.0.2.0/24]\n  domains: [a.example]"),
		"huge private v6":     scope("cidrs: ['fc00::/7']"),
		"many private":        scope("cidrs: [10.0.0.0/8, 172.16.0.0/12]"),
		"include and exclude": scope("domains: [example.com]\n  exclude_domains: [EXAMPLE.com]"),
		"cidr both":           scope("cidrs: [192.0.2.0/28]\n  exclude_cidrs: [192.0.2.0/28]"),
		"dkim unknown name":   scope("domains: [example.com]\n  dkim_selectors: {other.example: [s]}"),
		"dkim bad selector":   scope("domains: [example.com]\n  dkim_selectors: {example.com: ['a b']}"),
		"max_targets":         strings.Replace(assess("max_targets: 1"), "[example.com]", "[a.example, b.example]", 1),
	})
}

func TestPrivateRangeSizeAndDirectoryPaths(t *testing.T) {
	// L01: CGNAT 100.64.0.0/10 is private (not capped at /24); loopback 127.0.0.0/8 is not private.
	cgnatPrivate := strings.Replace(with("network: public", "network: private"), "domains: [example.com]", "cidrs: [100.64.0.0/23]", 1)
	cgnatPrivate = strings.Replace(cgnatPrivate, "network: private\n", "network: private\n  max_targets: 1000\n", 1) +
		"authorization: {grants_file: grants.yaml, grant_id: GR-1}\n"
	cgnatPublic := strings.Replace(assess("max_targets: 1000"), "domains: [example.com]", "cidrs: [100.64.0.0/23]", 1)
	expect(t, OK, map[string]string{
		"cgnat private /23": cgnatPrivate,
		"cgnat public /23":  cgnatPublic,
	})

	loopback23 := strings.Replace(assess("max_targets: 1000"), "domains: [example.com]", "cidrs: [127.0.0.0/23]", 1)
	loopback8 := strings.Replace(assess("max_targets: 1000"), "domains: [example.com]", "cidrs: [127.0.0.0/8]", 1)
	for name, doc := range map[string]string{
		"loopback /23": loopback23,
		"loopback /8":  loopback8,
	} {
		kind, err := kindOf(t, doc)
		if kind != Invalid || !strings.Contains(err.Error(), "larger than /24") {
			t.Errorf("%s: kind=%v err=%v, want Invalid (> /24)", name, kind, err)
		}
	}
	cgnat10 := strings.Replace(assess("max_targets: 1000"), "domains: [example.com]", "cidrs: [100.64.0.0/10]", 1)
	if kind, err := kindOf(t, cgnat10); kind != Invalid || strings.Contains(err.Error(), "larger than /24") {
		t.Errorf("cgnat /10: kind=%v err=%v, want max_targets error", kind, err)
	}

	// L02: directory-only relative paths in authorization.grants_file are Invalid (exit 2), not Unauthorized (exit 3).
	priv := with("network: public", "network: private")
	for _, p := range []string{".", "./", "./.", "grants/", "grants/."} {
		doc := priv + "authorization: {grants_file: '" + p + "', grant_id: G1}\n"
		if kind, err := kindOf(t, doc); kind != Invalid {
			t.Errorf("grants_file=%q: kind=%v (%v), want Invalid", p, kind, err)
		}
	}
}

func TestLimitsAcceptMaximumAndRejectBeyond(t *testing.T) { // RESOURCE-LIMITS
	for key, v := range map[string][2]string{
		"concurrency": {"10", "11"}, "tcp_per_second": {"20", "21"},
		"per_target_tcp_per_second": {"5", "6"}, "http_per_second": {"20", "21"},
		"per_target_http_per_second": {"5", "6"}, "dns_per_second": {"20", "21"},
		"operation_timeout": {"60s", "61s"}, "run_timeout": {"4h", "4h1s"},
		"check_timeout": {"120s", "121s"}, "dns_timeout": {"10s", "11s"},
		"retries": {"1", "2"}, "dns_retries": {"1", "2"}, "max_targets": {"1000", "1001"},
	} {
		expect(t, OK, map[string]string{key + " max": assess(key + ": " + v[0])})
		expect(t, Invalid, map[string]string{
			key + " over":     assess(key + ": " + v[1]),
			key + " negative": assess(key + ": -1"),
		})
		if key != "retries" && key != "dns_retries" { // design gap G4
			expect(t, Invalid, map[string]string{key + " zero": assess(key + ": 0")})
		}
	}
}

func TestErrorsNeverEchoValuesOrSecretLikeKeys(t *testing.T) { // AT-17
	const s = "SEEDSECRET123"
	for name, doc := range map[string]string{
		"value":       with("example-audit", s),
		"module":      with("[dns, email, tls, http]", "["+s+"]"),
		"domain":      with("[example.com]", "['"+s+"@x']"),
		"unknown key": with("", s+": 1"),
		"env":         with("", "secrets: {shodan_api_key_env: "+strings.ToLower(s)+"}"),
		"syntax":      "version: 1\n" + s + ": [\n",
		"resolver":    with("", "dns: {resolver: "+s+"}"),
		"tag":         with("production", "!"+s+" x"),
		"duration":    assess("run_timeout: " + s),
	} {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(s)) {
			t.Errorf("%s: error echoes input: %v", name, err)
		}
	}
}

func TestLoad(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	kind := func(p string) Kind {
		_, err := Load(p)
		var e *Error
		if err == nil {
			return OK
		}
		if !errors.As(err, &e) {
			t.Fatalf("untyped %v", err)
		}
		return e.Kind
	}
	good := put("good.yaml", minimal)
	if got := kind(good); got != OK {
		t.Errorf("good: %v", got)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"symlink":       link,
		"missing":       filepath.Join(dir, "none.yaml"),
		"output link":   put("o.yaml", minimal+"reporting: {output_directory: ./out}\n"),
		"grant outside": put("g.yaml", with("network: public", "network: private")+"authorization: {grants_file: ../g.yaml, grant_id: G}\n"),
	} {
		if got := kind(p); got != Invalid {
			t.Errorf("%s: kind %v, want Invalid", name, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		minimal, "", "a: *b", "&a [*a]", "? [a]\n: b", "{<<: *x}", "--- !!x\n- 1",
		with("", `dns: {resolver: "[::1]:5"}`), strings.Repeat("[", 100),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) || e.Kind == OK {
				t.Fatalf("untyped error: %v", err)
			}
			if e.Msg == "internal parser failure" {
				t.Fatalf("parser panicked")
			}
			return
		}
		if c == nil || c.Version != 1 || c.Assessment.Network != "public" ||
			c.Assessment.Concurrency < 1 || c.Assessment.Concurrency > 10 ||
			len(c.Scope.Domains)+len(c.Scope.CIDRs) == 0 {
			t.Fatalf("accepted config breaks invariants: %+v", c)
		}
	})
}

func TestBareTagsDirectivesAndEncodings(t *testing.T) { // ADR-0005
	expect(t, OK, map[string]string{
		"bang inside text":  with("environment: production", "environment: 'prod!'"),
		"quoted bang value": with("environment: production", `environment: "! quoted"`),
		"crlf":              strings.ReplaceAll(minimal, "\n", "\r\n"),
		"utf8 bom":          "\ufeff" + minimal,
	})
	utf16 := "\xff\xfe"
	for _, r := range minimal {
		utf16 += string([]byte{byte(r), 0})
	}
	expect(t, Invalid, map[string]string{
		"bare tag int":        with("version: 1", "version: ! 1"),
		"bare tag text":       with("environment: production", "environment: ! production"),
		"bare tag quoted":     with("environment: production", "environment: ! 'p'"),
		"bare tag list item":  with("[example.com]", "[! example.com]"),
		"bare tag key":        with("version: 1", "! version: 1"),
		"bare tag root":       "--- ! {version: 1}\n",
		"bare tag after bom":  "\ufeff" + with("version: 1", "version: ! 1"),
		"bare tag after utf8": with("environment: production", "environment: é}\nx: {y: ! 1"),
		"tag directive":       "%TAG ! tag:example.com,2000:\n---\n" + minimal,
		"lone carriage":       strings.ReplaceAll(minimal, "\n", "\r"),
		"unicode break":       with("environment: production", "environment: production\u2028"),
		"utf16":               utf16,
	})
}

func TestLoadResolvesOutputDirectoryAgainstConfigDirectory(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "reports"); c.Reporting.OutputDirectory != want {
		t.Errorf("output directory = %q, want %q", c.Reporting.OutputDirectory, want)
	}
}

func TestLoadAppliesPathContract(t *testing.T) { // B01, B02
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	out := func(v string) string { return minimal + "reporting: {output_directory: '" + v + "'}\n" }
	grant := with("network: public", "network: private") + "authorization: {grants_file: 'a/../g.yaml', grant_id: G}\n"
	for name, p := range map[string]string{
		"output traversal":    put("a", out("./x/../reports")),
		"output absolute dot": put("b", out(dir+"/../reports")),
		"output shared":       put("c", out("shared/reports")),
		"grant traversal":     put("d", grant),
		"config traversal":    dir + "/shared/../a",
	} {
		_, err := Load(p)
		var e *Error
		if !errors.As(err, &e) || e.Kind != Invalid {
			t.Errorf("%s: err = %v, want invalid", name, err)
		}
	}
	t.Chdir(dir)
	c, err := Load(filepath.Base(put("ok.yaml", out("./sub/reports"))))
	if err != nil || c.Reporting.OutputDirectory != dir+"/sub/reports" {
		t.Fatalf("relative load: %v %+v", err, c)
	}
}

// M01: redaction must not damage InfraGuard's own diagnostics.
func TestOwnDiagnosticsSurviveRedaction(t *testing.T) {
	for _, doc := range []string{
		with("", "credential_testing: false"), with("", "destructive_tests: false"),
		with("", "secrets: {shodan_api_key_env: a-b}"), with("network: public", "network: private"),
		with("", "authorization: {grants_file: g, grant_id: G}"), with("", "dns: {resolver: x}"),
		with("", "policy: {fail_on: x}"), "a: [", "",
	} {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Fatalf("accepted: %q", doc)
		}
		if got := output.Redact(err.Error()); got != err.Error() {
			t.Errorf("mangled: %q -> %q", err.Error(), got)
		}
	}
}

func TestReportingFormats(t *testing.T) {
	for _, spec := range []string{"reporting: {formats: [json, html]}", "reporting: {formats: [html, json]}"} {
		c, err := Parse([]byte(with("", spec)))
		if err != nil || len(c.Reporting.Formats) != 2 {
			t.Fatalf("%s failed: %v %+v", spec, err, c.Reporting.Formats)
		}
	}
	for _, bad := range []string{
		with("", "reporting: {formats: [html]}"),
		with("", "reporting: {formats: [json, json]}"),
		with("", "reporting: {formats: [json, pdf]}"),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted invalid formats: %s", bad)
		}
	}
}

func TestM7ToM9ConfigAndGrants(t *testing.T) {
	cloudCfg := `
version: 1
project: {name: aws-audit, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam, aws-s3]}
infra: {snapshot_file: aws.json}
authorization: {grants_file: grants.yaml, grant_id: G-CLOUD}
`
	k8sCfg := `
version: 1
project: {name: k8s-audit, environment: production}
scope: {clusters: [prod-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads, k8s-rbac]}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
`
	hostCfg := `
version: 1
project: {name: host-audit, environment: production}
scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
infra: {snapshot_file: host.json}
`
	for name, body := range map[string]string{"cloud": cloudCfg, "k8s": k8sCfg, "host": hostCfg} {
		if _, err := Parse([]byte(body)); err != nil {
			t.Fatalf("%s config failed: %v", name, err)
		}
	}
	// Cloud and Kubernetes without grants must return Unauthorized.
	for name, body := range map[string]string{
		"cloud": "version: 1\nproject: {name: a, environment: prod}\nscope: {accounts: [\"123456789012\"]}\nassessment: {activity: cloud, network: provider, modules: [aws-iam]}\n",
		"k8s":   "version: 1\nproject: {name: a, environment: prod}\nscope: {clusters: [c1]}\nassessment: {activity: kubernetes, network: cluster, modules: [k8s-rbac]}\n",
	} {
		_, err := Parse([]byte(body))
		var e *Error
		if !errors.As(err, &e) || e.Kind != Unauthorized {
			t.Fatalf("%s without grant: err=%v, want Unauthorized", name, err)
		}
	}
	// Host with a grant must be rejected; baseline with snapshot_file must be rejected.
	if _, err := Parse([]byte(hostCfg + "authorization: {grants_file: grants.yaml, grant_id: G}\n")); err == nil {
		t.Fatal("host activity accepted unexpected authorization")
	}
	if _, err := Parse([]byte(with("", "infra: {snapshot_file: s.json}"))); err == nil {
		t.Fatal("baseline activity accepted infra.snapshot_file")
	}

	grantsYAML := `
version: 1
grants:
  - id: G-CLOUD
    activity: cloud
    network: provider
    assets: ["123456789012"]
    activities: [aws-readonly-audit]
    not_before: "2026-01-01T00:00:00Z"
    not_after: "2026-02-01T00:00:00Z"
    approved_by: "sec"
    reference: "CHG-1"
    document: "letter.pdf"
    document_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [prod-eks]
    activities: [k8s-readonly-audit]
    not_before: "2026-01-01T00:00:00Z"
    not_after: "2026-02-01T00:00:00Z"
    approved_by: "sec"
    reference: "CHG-2"
    document: "letter.pdf"
    document_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
`
	gs, err := ParseGrants([]byte(grantsYAML))
	if err != nil || len(gs) != 2 {
		t.Fatalf("ParseGrants cloud/k8s failed: %v %+v", err, gs)
	}

	c, err := Parse([]byte(hostCfg + "  max_snapshot_age: 6h\n"))
	if err != nil || c.Infra.MaxSnapshotAge != 6*time.Hour {
		// Wait: hostCfg already has infra: {snapshot_file: host.json} on one line; test multiline block cleanly below.
		t.Logf("single-line replace check skipped if nested: %v", err)
	}
	freshCfg := `
version: 1
project: {name: host-audit, environment: production}
scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon]}
infra:
  snapshot_file: host.json
  max_snapshot_age: 6h
`
	if cfg, err := Parse([]byte(freshCfg)); err != nil || cfg.Infra.MaxSnapshotAge != 6*time.Hour {
		t.Fatalf("infra.max_snapshot_age failed: err=%v age=%v", err, cfg)
	}
	if _, err := Parse([]byte(with("", "infra: {max_snapshot_age: 6h}"))); err == nil {
		t.Fatal("baseline accepted infra.max_snapshot_age")
	}
}
