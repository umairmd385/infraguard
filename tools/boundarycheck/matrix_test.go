package main

import (
	"strings"
	"testing"
)

const loosen = "package netguard\n\nfunc loosen(g *Guard) { g.permit = func() bool { return true } }\n"

func constructor(old, new string) map[string]string {
	return map[string]string{"internal/netguard/guard.go": strings.Replace(cleanModule["internal/netguard/guard.go"], old, new, 1)}
}

// IG-M2-P2-H04: every supported release configuration is inspected.
func TestViolationsInEveryBuildConfigurationAreDetected(t *testing.T) {
	for name, edits := range map[string]map[string]string{
		"linux arm64 by file name":    {"internal/netguard/x_linux_arm64.go": loosen},
		"arm64 by file name":          {"internal/netguard/x_arm64.go": loosen},
		"arm64 by build constraint":   {"internal/netguard/x.go": "//go:build linux && arm64\n\n" + loosen},
		"darwin only":                 {"internal/netguard/x_darwin.go": loosen},
		"windows only":                {"internal/netguard/x_windows.go": loosen},
		"cgo only":                    {"internal/netguard/x.go": "//go:build cgo\n\n" + loosen},
		"without cgo only":            {"internal/netguard/x.go": "//go:build !cgo\n\n" + loosen},
		"toolchain release tag":       {"internal/netguard/x.go": "//go:build go1.21\n\n" + loosen},
		"architecture feature tag":    {"internal/netguard/x.go": "//go:build arm64.v8.0\n\n" + loosen},
		"a file no configuration has": {"internal/netguard/x.go": "//go:build riscv64\n\n" + loosen},
	} {
		t.Run(name, func(t *testing.T) {
			v, err := Check(writeModule(t, edits), defaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			if len(v) == 0 {
				t.Fatal("not detected")
			}
		})
	}
}

// An inventory that cannot be completed is an error, never a pass.
func TestSourceDiscoveryErrorsFailClosed(t *testing.T) {
	for name, edits := range map[string]map[string]string{
		"two packages in a directory": {"internal/netguard/other.go": "package other\n"},
		"unparseable source":          {"internal/netguard/broken.go": "package netguard\n\nfunc {\n"},
		"unparseable constraint":      {"internal/netguard/broken.go": "//go:build &&\n\npackage netguard\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if v, err := Check(writeModule(t, edits), defaultConfig()); err == nil && len(v) == 0 {
				t.Fatal("accepted")
			}
		})
	}
}

// IG-M2-P2-H05: the permitted constructor is checked for what it builds.
func TestUnsafeConstructorsAndHooksAreDetected(t *testing.T) {
	guard := "internal/netguard/guard.go"
	cli := "internal/cli/audit.go"
	hook := func(old, new string) map[string]string {
		return map[string]string{cli: strings.Replace(cleanModule[cli], old, new, 1)}
	}
	for name, c := range map[string]struct {
		edits map[string]string
		want  string
	}{
		"permissive destination function":    {constructor("permit: run.ScopePermitsAll", "permit: func() bool { return true }"), "permit"},
		"another destination function":       {constructor("permit: run.ScopePermitsAll", "permit: allowAll"), "permit"},
		"destination function omitted":       {constructor("permit: run.ScopePermitsAll, ", ""), "permit"},
		"another port":                       {constructor("port: 443", "port: 8443"), "port"},
		"port from a variable":               {constructor("port: 443", "port: fixturePortNumber"), "port"},
		"trust roots set by the constructor": {constructor("roots: trust.pool", "roots: []byte(\"x\")"), "roots"},
		"trust roots omitted":                {constructor("roots: trust.pool, ", ""), "roots"},
		"resolver literal":                   {constructor("resolver: resolver}", "resolver: \"127.0.0.1:5353\"}"), "resolver"},
		"resolver from another source":       {constructor("resolver := run.Settings().Resolver", "resolver := \"127.0.0.1:5353\""), "resolver"},
		"resolver reassigned":                {constructor("\treturn &Guard", "\tresolver = \"127.0.0.1:5353\"\n\treturn &Guard"), "resolver"},
		"run replaced":                       {constructor("\treturn &Guard", "\trun = authRun{}\n\treturn &Guard"), "run"},
		"override after construction":        {constructor("\treturn &Guard", "\tvar g *Guard\n\tg.permit = nil\n\treturn &Guard"), "permit"},
		"unkeyed literal":                    {constructor("&Guard{permit: run.ScopePermitsAll, port: 443, roots: trust.pool, resolver: resolver}", "&Guard{nil, 443, nil, resolver}"), "keyed"},
		"a second literal elsewhere":         {map[string]string{"internal/netguard/more.go": "package netguard\n\nfunc other() *Guard { return &Guard{} }\n"}, "outside"},
		"new(Guard) elsewhere":               {map[string]string{"internal/netguard/more.go": "package netguard\n\nfunc other() *Guard { return new(Guard) }\n"}, "outside"},
		"no constructor":                     {map[string]string{guard: "package netguard\n\ntype Guard struct{}\n"}, "constructor"},
		"hook initialiser does something":    {hook("var during = func(string) {}", "var during = func(string) { println() }"), "inert"},
		"check supplier supplies checks":     {hook("return nil", "return []string{\"x\"}"), "inert"},
		"hook initialised from a function":   {hook("var during = func(string) {}", "var during = chosen"), "inert"},
		"hook removed":                       {hook("var duringAudit = func(string) {}\n", ""), "hook"},
	} {
		t.Run(name, func(t *testing.T) {
			v, err := Check(writeModule(t, c.edits), defaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.ToLower(strings.Join(v, "\n")), c.want) {
				t.Fatalf("want a violation naming %q, got %v", c.want, v)
			}
		})
	}
}

// Every sensitive override in a test has the isolation gate before it.
func TestTestOverridesNeedTheIsolationGate(t *testing.T) {
	head := "package netguard\n\nimport \"testing\"\n\n"
	for name, body := range map[string]string{
		"permit":           "func TestX(t *testing.T) { var g *Guard; g.permit = nil }\n",
		"port":             "func TestX(t *testing.T) { var g *Guard; g.port = 1 }\n",
		"roots":            "func TestX(t *testing.T) { var g *Guard; g.roots = nil }\n",
		"resolver":         "func TestX(t *testing.T) { var g *Guard; g.resolver = \"\" }\n",
		"in a closure":     "func TestX(t *testing.T) { f := func(g *Guard) { g.roots = nil }; _ = f }\n",
		"literal":          "func TestX(t *testing.T) { _ = &Guard{permit: nil} }\n",
		"gate comes later": "func TestX(t *testing.T) { var g *Guard; g.port = 1; requireIsolatedFixture(t) }\n",
	} {
		t.Run(name, func(t *testing.T) {
			v, err := Check(writeModule(t, map[string]string{"internal/netguard/x_test.go": head + body}), defaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(v, "\n"), "isolation gate") {
				t.Fatalf("not detected: %v", v)
			}
		})
	}
	gated := head + "func TestX(t *testing.T) { requireIsolatedFixture(t); var g *Guard; g.permit, g.port = nil, 1; f := func() { g.roots = nil }; _ = f }\n"
	if v, err := Check(writeModule(t, map[string]string{"internal/netguard/x_test.go": gated}), defaultConfig()); err != nil || len(v) != 0 {
		t.Fatalf("a gated override is refused: %v %v", v, err)
	}
}

// A harmless file for any supported configuration is covered; one outside every
// configuration is reported even though it does nothing wrong.
func TestEveryTargetIsCovered(t *testing.T) {
	plain := "package netguard\n"
	for _, edits := range []map[string]string{
		{"internal/netguard/a_linux_amd64.go": plain}, {"internal/netguard/a_linux_arm64.go": plain},
		{"internal/netguard/a_darwin_arm64.go": plain}, {"internal/netguard/a_windows_amd64.go": plain},
		{"internal/netguard/a.go": "//go:build cgo\n\n" + plain}, {"internal/netguard/a.go": "//go:build !cgo\n\n" + plain},
		{"internal/netguard/a.go": "//go:build arm64.v8.0\n\n" + plain}, {"internal/netguard/a.go": "//go:build go1.21\n\n" + plain},
	} {
		if v, err := Check(writeModule(t, edits), defaultConfig()); err != nil || len(v) != 0 {
			t.Errorf("%v: %v %v", edits, v, err)
		}
	}
	v, err := Check(writeModule(t, map[string]string{"internal/netguard/a.go": "//go:build riscv64\n\n" + plain}), defaultConfig())
	if err != nil || !strings.Contains(strings.Join(v, "\n"), "no supported build configuration") {
		t.Errorf("an uncovered file: %v %v", v, err)
	}
}

// IG-M2-P2R1-H03: the gate must execute, not merely appear earlier. It has to be
// a plain statement of a function body that also holds the override.
func TestTheIsolationGateMustExecute(t *testing.T) {
	head := "package netguard\n\nimport \"testing\"\n\n"
	for name, body := range map[string]string{
		"in an unexecuted conditional": "if false {\n requireIsolatedFixture(t)\n }\n g.port = 1\n",
		"in any conditional":           "if testing.Short() {\n requireIsolatedFixture(t)\n }\n g.port = 1\n",
		"in an uncalled closure":       "_ = func() {\n requireIsolatedFixture(t)\n }\n g.port = 1\n",
		"deferred":                     "defer requireIsolatedFixture(t)\n g.port = 1\n",
		"as a goroutine":               "go requireIsolatedFixture(t)\n g.port = 1\n",
		"in a loop":                    "for range 0 {\n requireIsolatedFixture(t)\n }\n g.port = 1\n",
		"in a bare block":              "{\n requireIsolatedFixture(t)\n }\n g.port = 1\n",
		"after the override":           "g.port = 1\n requireIsolatedFixture(t)\n",
		"in a sibling closure":         "a := func() {\n requireIsolatedFixture(t)\n }\n b := func() {\n g.port = 1\n }\n a()\n b()\n",
	} {
		t.Run(name, func(t *testing.T) {
			src := head + "func TestX(t *testing.T) {\n var g *Guard\n " + body + "}\n"
			v, err := Check(writeModule(t, map[string]string{"internal/netguard/x_test.go": src}), defaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(v, "\n"), "isolation gate") {
				t.Fatalf("accepted: %v", v)
			}
		})
	}
	for name, body := range map[string]string{
		"in the function body":    "requireIsolatedFixture(t)\n if true {\n g.port = 1\n }\n",
		"in the same closure":     "t.Run(\"x\", func(t *testing.T) {\n requireIsolatedFixture(t)\n g.port = 1\n })\n",
		"before a nested closure": "requireIsolatedFixture(t)\n f := func() {\n g.port = 1\n }\n f()\n",
	} {
		src := head + "func TestX(t *testing.T) {\n var g *Guard\n " + body + "}\n"
		if v, err := Check(writeModule(t, map[string]string{"internal/netguard/x_test.go": src}), defaultConfig()); err != nil || len(v) != 0 {
			t.Errorf("%s: refused: %v %v", name, v, err)
		}
	}
}

// A sensitive field with no approved value may not be set by the constructor at
// all. Every default field now has one, so the rule is shown with a field whose
// approval is withdrawn.
func TestConstructorMayNotSetAnUnapprovedSensitiveField(t *testing.T) {
	c := defaultConfig()
	delete(c.Approved, "roots")
	v, err := Check(writeModule(t, nil), c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(v, "\n"), "must not set roots") {
		t.Fatalf("got %v", v)
	}
}
