package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A clean synthetic module with the same shape as the real one.
var cleanModule = map[string]string{
	"go.mod": "module fx\n\ngo 1.21\n",
	"cmd/infraguard/main.go": `package main

import (
	"fmt"
	"os"
)

func main() { fmt.Println(os.Args) }
`,
	"internal/cli/audit.go": `package cli

var checksFor = func() []string { return nil }
var during = func(string) {}
var duringAudit = func(string) {}
var expectFor = func() []string { return nil }
`,
	"internal/cli/checks_testhook.go": `//go:build infraguard_testchecks

package cli

func init() { checksFor = func() []string { return []string{"x"} } }
`,
	"internal/netguard/guard.go": `package netguard

type settings struct{ Resolver string }
type authRun struct{}

func (authRun) ScopePermitsAll() bool { return false }
func (authRun) Settings() settings    { return settings{} }
func systemResolver() (string, error) { return "", nil }

var trust struct{ pool []byte }

type Guard struct {
	permit   func() bool
	port     uint16
	roots    []byte
	resolver string
}

func open(run authRun) (*Guard, error) {
	resolver := run.Settings().Resolver
	if resolver == "" {
		var err error
		if resolver, err = systemResolver(); err != nil {
			return nil, err
		}
	}
	return &Guard{permit: run.ScopePermitsAll, port: 443, roots: trust.pool, resolver: resolver}, nil
}
`,
}

func writeModule(t *testing.T, edits map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{}
	for k, v := range cleanModule {
		files[k] = v
	}
	for k, v := range edits {
		if v == "" {
			delete(files, k)
		} else {
			files[k] = v
		}
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// dependencyViolations is what the release script checks with go list: the
// shipped command must not link the testing packages.
func dependencyViolations(t *testing.T, root string, c config) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", "./cmd/infraguard")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	var out []string
	for _, p := range strings.Fields(string(b)) {
		for _, bad := range c.ForbiddenImports {
			if p == bad {
				out = append(out, "the shipped command links "+p)
			}
		}
	}
	return out
}

func run(t *testing.T, edits map[string]string) []string {
	t.Helper()
	root := writeModule(t, edits)
	v, err := Check(root, defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	return append(v, dependencyViolations(t, root, defaultConfig())...)
}

func TestCleanModulePasses(t *testing.T) {
	if v := run(t, nil); len(v) != 0 {
		t.Fatalf("a clean module is refused: %v", v)
	}
}

// Positive controls: every deliberate violation must be reported (P2-I08).
func TestEveryDeliberateViolationIsDetected(t *testing.T) {
	cases := map[string]struct {
		edits map[string]string
		want  string
	}{
		"test hook without its build tag": {map[string]string{"internal/cli/checks_testhook.go": "package cli\n\nfunc init() { checksFor = func() []string { return nil } }\n"},
			"fixture"},
		"an unlisted fixture file under the tag": {map[string]string{"internal/cli/extra.go": "//go:build infraguard_testchecks\n\npackage cli\n"},
			"not an approved fixture file"},
		"an approved fixture file is missing the tag": {map[string]string{"internal/cli/checks_testhook.go": "//go:build linux\n\npackage cli\n\nfunc init() {}\n"},
			"not gated"},
		"production imports testing": {map[string]string{"internal/cli/helper.go": "package cli\n\nimport \"testing\"\n\nvar _ = testing.Short\n"},
			"imports testing"},
		"production imports httptest": {map[string]string{"internal/cli/helper.go": "package cli\n\nimport _ \"net/http/httptest\"\n"},
			"imports net/http/httptest"},
		"environment variable activates a fixture": {map[string]string{"internal/cli/env.go": "package cli\n\nimport \"os\"\n\nvar mode = os.Getenv(\"INFRAGUARD_TEST_CHECK\")\n"},
			"INFRAGUARD_TEST_CHECK"},
		"fixture env name hidden in a string": {map[string]string{"internal/cli/env.go": "package cli\n\nconst n = \"INFRAGUARD_FIXTURE_NETWORK\"\n"},
			"INFRAGUARD_FIXTURE_NETWORK"},
		"unlisted production env read": {map[string]string{"internal/cli/env.go": "package cli\n\nimport \"os\"\n\nfunc f() string { return os.Getenv(\"HOME\") }\n"},
			"environment read"},
		"destination override assigned outside open": {map[string]string{"internal/netguard/override.go": "package netguard\n\nfunc (g *Guard) loosen() { g.permit = func() bool { return true } }\n"},
			"permit"},
		"port override assigned outside open": {map[string]string{"internal/netguard/override.go": "package netguard\n\nfunc (g *Guard) retarget(p uint16) { g.port = p }\n"},
			"port"},
		"trust-root override outside open": {map[string]string{"internal/netguard/override.go": "package netguard\n\nfunc (g *Guard) trust(r []byte) { g.roots = r }\n"},
			"roots"},
		"override in a literal outside open": {map[string]string{"internal/netguard/override.go": "package netguard\n\nfunc other() *Guard { return &Guard{permit: func() bool { return true }} }\n"},
			"outside the constructor"},
		"production assigns a hook": {map[string]string{"internal/cli/hook.go": "package cli\n\nfunc init() { during = func(string) {} }\n"},
			"hook"},
		"production reassigns the check supplier": {map[string]string{"internal/cli/real.go": "package cli\n\nfunc init() { checksFor = func() []string { return []string{\"real\"} } }\n"},
			"hook"},
		"fixture-named exported function": {map[string]string{"internal/cli/f.go": "package cli\n\nfunc EnableFixtureNetwork() {}\n"},
			"fixture-named"},
		"testing reached through a dependency": {map[string]string{"internal/cli/helper.go": "package cli\n\nimport _ \"fx/internal/dep\"\n", "internal/dep/dep.go": "package dep\n\nimport \"testing\"\n\nvar _ = testing.Short\n", "cmd/infraguard/main.go": "package main\n\nimport _ \"fx/internal/cli\"\n\nfunc main() {}\n"},
			"testing"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			v := run(t, c.edits)
			if len(v) == 0 {
				t.Fatalf("not detected")
			}
			if !strings.Contains(strings.ToLower(strings.Join(v, "\n")), strings.ToLower(c.want)) {
				t.Fatalf("detected, but not as %q: %v", c.want, v)
			}
		})
	}
}

// Test files may do all of this; only production files are inspected.
func TestTestFilesAreNotProduction(t *testing.T) {
	v := run(t, map[string]string{
		"internal/netguard/guard_test.go": "package netguard\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) { requireIsolatedFixture(t); var g *Guard; g.permit = func() bool { return true }; g.port = 1 }\n",
		"internal/cli/audit_test.go":      "package cli\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestY(t *testing.T) { during = func(string) {}; _ = os.Getenv(\"INFRAGUARD_TEST_CHECK\") }\n",
	})
	if len(v) != 0 {
		t.Fatalf("test files are refused: %v", v)
	}
}

// The real repository must satisfy its own boundary.
func TestTheRepositoryKeepsItsBoundary(t *testing.T) {
	v, err := Check("../..", defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	v = append(v, dependencyViolations(t, "../..", defaultConfig())...)
	if len(v) != 0 {
		t.Fatalf("boundary violations:\n%s", strings.Join(v, "\n"))
	}
}
