package main

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const check = "internal/checks/web/web.go"

// pkg is a Go file of package name importing the given specs.
func pkg(name, body string, imports ...string) string {
	s := "package " + name + "\n"
	for _, i := range imports {
		s += "import " + i + "\n"
	}
	return s + body + "\n"
}

func q(path string) string { return `"` + path + `"` }

// boundaryModule is the clean module plus one check package using only what it
// may, and the packages it is allowed to name.
func boundaryModule(edits map[string]string) map[string]string {
	m := map[string]string{
		check: pkg("web", `
type prober interface {
	Get(context.Context, netguard.Handle) (netguard.Response, error)
}

var _ engine.Result
var _ findings.State
var _ = netip.ParseAddr
var _ *x509.Certificate
var _ = fmt.Sprintf
var _ = helper.Name`,
			q("context"), q("fmt"), q("net/netip"), q("crypto/x509"), q("fx/internal/engine"),
			q("fx/internal/findings"), q("fx/internal/netguard"), q("fx/internal/helper")),
		"internal/helper/helper.go": pkg("helper", `func Name(s string) string { return strings.ToLower(s) }`, q("strings")),
		"internal/engine/engine.go": pkg("engine", `type Result struct{}; type Supervisor struct{}`, q("fx/internal/netguard")),
		"internal/findings/f.go":    pkg("findings", `type State string`),
		"internal/netguard/api.go":  pkg("netguard", `type Handle struct{}; type Response struct{ C net.Conn }`, q("net"), q("syscall"), q("os")),
	}
	maps.Copy(m, edits)
	return m
}

func violations(t *testing.T, edits map[string]string) string {
	t.Helper()
	v, err := Check(writeModule(t, boundaryModule(edits)), defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(v, "\n")
}

func TestACheckUsingOnlyApprovedPathsPasses(t *testing.T) {
	if v := violations(t, nil); v != "" {
		t.Fatal(v)
	}
}

func TestDirectCapabilityImportsAreRefused(t *testing.T) {
	for _, p := range []string{"net", "net/http", "net/textproto", "crypto/tls", "os", "os/exec", "syscall", "unsafe",
		"plugin", "reflect", "io", "log", "runtime", "golang.org/x/sys/unix", "github.com/miekg/dns",
		"fx/internal/netguard/sub", "fx/internal/store", "C", "some.example/unknown"} {
		for form, spec := range map[string]string{"plain": q(p), "alias": "x " + q(p), "blank": "_ " + q(p), "dot": ". " + q(p)} {
			edits := map[string]string{"internal/checks/web/bad.go": pkg("web", "", spec),
				"internal/store/s.go": pkg("store", "", q("os")), "internal/netguard/sub/s.go": pkg("sub", "", q("net"))}
			want := q(p)
			switch p { // module packages are followed to the capability they hold
			case "fx/internal/store":
				want = "internal/store -> " + q("os")
			case "fx/internal/netguard/sub":
				want = "internal/netguard/sub -> " + q("net")
			}
			if v := violations(t, edits); !strings.Contains(v, want) {
				t.Errorf("%s %s: %q", form, p, v)
			}
		}
	}
}

func TestWrappersAreFollowedAndTheChainIsNamed(t *testing.T) {
	for name, capability := range map[string]struct{ imp, body string }{
		"network":    {"net", `var Dial = net.Dial`},
		"processes":  {"os/exec", `type Cmd = exec.Cmd`},
		"filesystem": {"os", `func Read(p string) ([]byte, error) { return os.ReadFile(p) }`},
		"unsafe":     {"unsafe", `type P = unsafe.Pointer`},
		"plugin":     {"plugin", `var Open = plugin.Open`},
		"cgo":        {"C", ``},
		"client":     {"net/http", `type Client interface{ http.RoundTripper }`},
	} {
		edits := map[string]string{
			"internal/helper/helper.go": pkg("helper", `func Name(s string) string { return one.F(s) }`, q("fx/internal/one")),
			"internal/one/one.go":       pkg("one", `func F(s string) string { return s }`, q("fx/internal/two/three")),
			"internal/two/three/w.go":   pkg("netutil", capability.body, q(capability.imp)),
		}
		v := violations(t, edits)
		want := "internal/checks/web -> internal/helper -> internal/one -> internal/two/three -> " + q(capability.imp)
		if !strings.Contains(v, want) {
			t.Errorf("%s: %q", name, v)
		}
	}
}

func TestEveryBuildVariantIsExamined(t *testing.T) {
	for name, file := range map[string]struct{ path, body string }{
		"build tag":    {"internal/helper/x.go", "//go:build sometag\n\n" + pkg("helper", "", q("os"))},
		"ignored":      {"internal/helper/x.go", "//go:build ignore\n\n" + pkg("helper", "", q("os"))},
		"architecture": {"internal/helper/x_arm64.go", pkg("helper", "", q("syscall"))},
		"system":       {"internal/checks/web/x_windows.go", pkg("web", "", q("os"))},
		"cgo only":     {"internal/checks/web/x.go", "//go:build cgo\n\n" + pkg("web", "", q("C"))},
		"assembly":     {"internal/helper/x_amd64.s", "// text\n"},
		"object":       {"internal/checks/web/x.syso", "binary"},
		"C source":     {"internal/checks/web/x.c", "int x;"},
		"linkname":     {"internal/helper/x.go", pkg("helper", "//go:linkname f runtime.f\nfunc f()")},
	} {
		if v := violations(t, map[string]string{file.path: file.body}); v == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOnlyTheApprovedNamesOfABoundaryPackageMayBeUsed(t *testing.T) {
	g, e := q("fx/internal/netguard"), q("fx/internal/engine")
	for name, file := range map[string]string{
		"the guard":           pkg("web", `var _ *netguard.Guard`, g),
		"opening a guard":     pkg("web", `var _ = netguard.Open`, g),
		"aliased guard":       pkg("web", `type G = ng.Guard`, "ng "+g),
		"a new export":        pkg("web", `var _ = netguard.RawConn`, g),
		"the supervisor":      pkg("web", `var _ engine.Supervisor`, e),
		"system roots":        pkg("web", `var _, _ = x509.SystemCertPool()`, q("crypto/x509")),
		"a trust pool":        pkg("web", `var _ = x.NewCertPool`, "x "+q("crypto/x509")),
		"own verification":    pkg("web", `var _ x509.VerifyOptions`, q("crypto/x509")),
		"printing":            pkg("web", `func f() { fmt.Println() }`, q("fmt")),
		"reading input":       pkg("web", `var _ = fmt.Scanln`, q("fmt")),
		"zone files":          pkg("web", `var _ = time.LoadLocation`, q("time")),
		"privileged method":   pkg("web", `type p interface{ Publish() }`),
		"asserted capability": pkg("web", `func f(x any) { x.(interface{ Close() }).Close() }`),
		"issuing handles":     pkg("web", `type p interface{ Issue(string, string, ...string) }`),
		"dot import":          pkg("web", "", ". "+q("strings")),
		"reassigned sentinel": pkg("web", `func f() { netguard.ErrRefused = nil }`, g),
		"address of a global": pkg("web", `var _ = &netguard.ErrRefused`, g),
	} {
		if v := violations(t, map[string]string{"internal/checks/web/bad.go": file}); v == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNamesDoNotDecide(t *testing.T) {
	for name, edits := range map[string]map[string]string{
		"a wrapper called netguard": {
			"internal/checks/web/bad.go":  pkg("web", "", q("fx/internal/util/netguard")),
			"internal/util/netguard/n.go": pkg("netguard", "", q("net")),
		},
		"a package called strings": {
			"internal/checks/web/bad.go": pkg("web", "", q("fx/internal/strings")),
			"internal/strings/s.go":      pkg("strings", "", q("os")),
		},
		"a nested check":                {"internal/checks/dns/mx/mx.go": pkg("mx", "", q("net"))},
		"under testdata":                {"internal/checks/web/testdata/h/h.go": pkg("h", "", q("net"))},
		"a check outside the namespace": {"internal/mischecks/m.go": pkg("mischecks", "var _ engine.Result", q("fx/internal/engine"))},
		"findings gains a capability":   {"internal/findings/g.go": pkg("findings", "", q("os"))},
	} {
		if v := violations(t, edits); v == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIncompleteDiscoveryFailsClosed(t *testing.T) {
	for name, prepare := range map[string]func(root string) error{
		"a missing package": func(root string) error { return os.RemoveAll(filepath.Join(root, "internal/helper")) },
		"only test files": func(root string) error {
			return os.Rename(filepath.Join(root, "internal/helper/helper.go"), filepath.Join(root, "internal/helper/h_test.go"))
		},
		"malformed source": func(root string) error {
			return os.WriteFile(filepath.Join(root, check), []byte("package web\nimport (\n"), 0o644)
		},
		"linked package": func(root string) error {
			return os.Symlink(filepath.Join(root, "internal/helper"), filepath.Join(root, "internal/checks/linked"))
		},
		"linked file": func(root string) error {
			return os.Symlink(filepath.Join(root, "internal/helper/helper.go"), filepath.Join(root, "internal/helper/l.go"))
		},
		// only the boundary reads testdata, so nothing else can refuse this one
		"malformed testdata package": func(root string) error {
			dir := filepath.Join(root, "internal/checks/web/testdata/h")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			return errors.Join( // a good file beside it: the package is not empty
				os.WriteFile(filepath.Join(dir, "ok.go"), []byte("package h\n"), 0o644),
				os.WriteFile(filepath.Join(dir, "h.go"), []byte("package h\nfunc {\n"), 0o644))
		},
		"nested module above a package": func(root string) error {
			return os.WriteFile(filepath.Join(root, "internal/go.mod"), []byte("module other\n"), 0o644)
		},
		"nested module": func(root string) error {
			return os.WriteFile(filepath.Join(root, "internal/helper/go.mod"), []byte("module other\n"), 0o644)
		},
		"no module file": func(root string) error { return os.Remove(filepath.Join(root, "go.mod")) },
	} {
		root := writeModule(t, boundaryModule(nil))
		if err := prepare(root); err != nil {
			t.Fatal(err)
		}
		if v, err := Check(root, defaultConfig()); err == nil && len(v) == 0 {
			t.Errorf("%s: passed", name)
		}
	}
}

// Every exported method of the real guard is classified: one a check may call,
// or one no check interface may declare.
func TestEveryGuardMethodIsClassified(t *testing.T) {
	c := defaultConfig()
	files, err := filepath.Glob("../../internal/netguard/*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || !fn.Name.IsExported() {
				continue
			}
			if s, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok && s.X.(*ast.Ident).Name == "Guard" {
				got = append(got, fn.Name.Name)
			}
		}
	}
	for _, m := range got {
		if slices.Contains(c.CheckGuardMethods, m) == slices.Contains(c.PrivilegedMethods, m) {
			t.Errorf("Guard.%s is not classified exactly once", m)
		}
	}
	if len(got) < 10 {
		t.Fatalf("found only %v", got)
	}
}

// The repository's own pure packages satisfy the rule they would be held to.
func TestRealPureParsingPackagesAreAcceptable(t *testing.T) {
	for _, dir := range []string{"internal/hostname", "internal/netaddr"} {
		c := defaultConfig()
		c.CheckDir = dir
		v, err := Check("../..", c)
		// standing in for a namespace, it is of course linked from outside, and real checks under internal/checks are outside dir
		v = slices.DeleteFunc(v, func(s string) bool {
			return strings.Contains(s, "links the check package") || strings.HasPrefix(s, "internal/checks/")
		})
		if err != nil || len(v) != 0 {
			t.Errorf("%s: %v %v", dir, err, v)
		}
	}
}

// A generic helper can supply VerifyOptions without naming it, and a zero value
// verifies against the system roots: the method itself is refused.
func TestVerifyCannotBeReachedByInference(t *testing.T) {
	body := `func zero[T, R any](f func(T) (R, error)) { var v T; _, _ = f(v) }

func f(c *x509.Certificate) { zero(c.Verify) }`
	if v := violations(t, map[string]string{"internal/checks/web/bad.go": pkg("web", body, q("crypto/x509"))}); v == "" {
		t.Fatal("accepted")
	}
}
