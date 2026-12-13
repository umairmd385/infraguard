package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlacementAndContractBypassRegression(t *testing.T) {
	engine := pkg("engine", `
type Result struct{}
type Check interface{
	Version() string
	Operations(string) []string
	Run()
}`)
	cases := map[string]struct {
		edits map[string]string
		want  string
	}{
		"duplicate engine imports embed": {
			edits: map[string]string{
				"internal/cli/dup.go": pkg("cli", `type w struct{ e1.Check }`, "e1 "+q("fx/internal/engine"), q("fx/internal/engine")),
			},
			want: "embeds the check contract",
		},
		"type alias embed in struct": {
			edits: map[string]string{
				"internal/cli/alias.go": pkg("cli", "type C = engine.Check\ntype w struct{ C }", q("fx/internal/engine")),
			},
			want: "embeds the check contract",
		},
		"type alias embed in interface": {
			edits: map[string]string{
				"internal/cli/ialias.go": pkg("cli", "type C = engine.Check\ntype I interface{ C }", q("fx/internal/engine")),
			},
			want: "embeds the check contract",
		},
		"cross-package type alias embed": {
			edits: map[string]string{
				"internal/helper/alias.go": pkg("helper", "type C = engine.Check", q("fx/internal/engine")),
				"internal/cli/use.go":      pkg("cli", "type w struct{ helper.C }", q("fx/internal/helper")),
			},
			want: "embeds the check contract",
		},
		"embedded opsOnly and runOnly named struct": {
			edits: map[string]string{
				"internal/cli/embed.go": pkg("cli", `
type opsOnly struct{}
func (opsOnly) Operations(string) []string { return nil }
type runOnly struct{}
func (runOnly) Run() {}
type combined struct{ opsOnly; runOnly }`),
			},
			want: "implements a check",
		},
		"embedded opsOnly and runOnly anonymous struct": {
			edits: map[string]string{
				"internal/cli/anon.go": pkg("cli", `
type opsOnly struct{}
func (opsOnly) Operations(string) []string { return nil }
type runOnly struct{}
func (runOnly) Run() {}
var _ = struct{ opsOnly; runOnly }{}`),
			},
			want: "implements a check",
		},
		"cross-package embedded opsOnly and runOnly": {
			edits: map[string]string{
				"internal/helper/parts.go": pkg("helper", `
type OpsOnly struct{}
func (OpsOnly) Operations(string) []string { return nil }
type RunOnly struct{}
func (RunOnly) Run() {}`),
				"internal/cli/comb.go": pkg("cli", `type combined struct{ helper.OpsOnly; helper.RunOnly }`, q("fx/internal/helper")),
			},
			want: "implements a check",
		},
		"type alias receiver": {
			edits: map[string]string{
				"internal/cli/talias.go": pkg("cli", `
type T struct{}
type A = T
func (A) Operations(string) []string { return nil }
func (T) Run() {}`),
			},
			want: "implements a check",
		},
		"parenthesized receiver": {
			edits: map[string]string{
				"internal/cli/paren.go": pkg("cli", `
type T struct{}
func ((T)) Operations(string) []string { return nil }
func (*(T)) Run() {}`),
			},
			want: "implements a check",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			c.edits["internal/engine/engine.go"] = engine
			if v := violations(t, c.edits); !contains(v, c.want) {
				t.Fatalf("want %q, got %q", c.want, v)
			}
		})
	}
}

func TestSuppliesChecksBypassRegression(t *testing.T) {
	engine := pkg("engine", "type Check interface{}\ntype Supervisor struct{ Registry int; Checks map[string]Check; Guard int }")
	sup := func(body string) string {
		return pkg("cli", "func f() {\n"+body+"\n}", q("fx/internal/engine"))
	}
	cases := map[string]map[string]string{
		"duplicate engine imports literal": {
			"internal/cli/x.go": pkg("cli", "func f() { _ = e1.Supervisor{Checks: nil} }", "e1 "+q("fx/internal/engine"), q("fx/internal/engine")),
		},
		"type alias Supervisor literal": {
			"internal/cli/x.go": sup("type S = engine.Supervisor\n_ = S{Checks: nil}"),
		},
		"type alias Supervisor assignment": {
			"internal/cli/x.go": sup("type S = engine.Supervisor\nvar s S\ns.Checks = nil"),
		},
		"elided slice literal": {
			"internal/cli/x.go": sup("_ = []engine.Supervisor{{Checks: nil}}"),
		},
		"elided pointer slice literal": {
			"internal/cli/x.go": sup("_ = []*engine.Supervisor{{Checks: nil}}"),
		},
		// The type may be elided only inside an array, slice or map literal; a
		// struct field's value must name it (`W{S: {...}}` does not compile).
		"elided array literal": {
			"internal/cli/x.go": sup("_ = [1]engine.Supervisor{{Checks: nil}}"),
		},
		"elided map value literal": {
			"internal/cli/x.go": sup("_ = map[string]engine.Supervisor{\"x\": {Checks: nil}}"),
		},
		"named nested struct literal": {
			"internal/cli/x.go": sup("type W struct{ S engine.Supervisor }\n_ = W{S: engine.Supervisor{Checks: nil}}"),
		},
		"unkeyed Supervisor literal": {
			"internal/cli/x.go": sup("_ = engine.Supervisor{1, nil, 1}"),
		},
		"pointer deref (*p).Checks": {
			"internal/cli/x.go": sup("var s engine.Supervisor\np := &s\n(*p).Checks = nil"),
		},
		"pointer to Checks field (*p = m)": {
			"internal/cli/x.go": sup("var s engine.Supervisor\np := &s.Checks\n*p = nil"),
		},
		"RangeStmt value into Checks": {
			"internal/cli/x.go": sup("var s engine.Supervisor\nfor _, s.Checks = range []map[string]engine.Check{nil} {}"),
		},
		"map element write on s.Checks": {
			"internal/cli/x.go": sup("var s engine.Supervisor\ns.Checks[\"a\"] = nil"),
		},
		"delete on s.Checks": {
			"internal/cli/x.go": sup("var s engine.Supervisor\ndelete(s.Checks, \"a\")"),
		},
		"clear on s.Checks": {
			"internal/cli/x.go": sup("var s engine.Supervisor\nclear(s.Checks)"),
		},
		"darwin-only aliased Supervisor": {
			"internal/cli/x_darwin.go": sup("type S = engine.Supervisor\n_ = S{Checks: nil}"),
		},
	}
	for name, edits := range cases {
		t.Run(name, func(t *testing.T) {
			edits["internal/engine/engine.go"] = engine
			if v := violations(t, edits); !contains(v, "Supervisor") {
				t.Fatalf("want Supervisor violation, got %q", v)
			}
		})
	}

	// Non-Supervisor structs with a field named Checks (like engine.Results) must pass.
	t.Run("non-Supervisor Checks field is allowed", func(t *testing.T) {
		edits := map[string]string{
			"internal/engine/engine.go": engine + "\ntype Results struct{ Checks []int }\n",
			"internal/cli/results.go":   pkg("cli", "func f(r *engine.Results, x []int) { r.Checks = x }", q("fx/internal/engine")),
		}
		if v := violations(t, edits); v != "" {
			t.Fatalf("unexpected violation: %q", v)
		}
	})
}

func TestMainBoundaryBypassRegression(t *testing.T) {
	guard := "internal/netguard/guard.go"
	ctorEdit := func(old, repl string) map[string]string {
		return map[string]string{guard: strings.Replace(cleanModule[guard], old, repl, 1)}
	}
	cases := map[string]struct {
		edits map[string]string
		want  string
	}{
		"aliased os": {
			edits: map[string]string{"internal/cli/env.go": pkg("cli", `func f() string { return sys.Getenv("HOME") }`, "sys "+q("os"))},
			want:  "environment read",
		},
		"dot-imported os": {
			edits: map[string]string{"internal/cli/env.go": pkg("cli", `func f() string { return Getenv("HOME") }`, ". "+q("os"))},
			want:  "environment read",
		},
		"aliased os in ignored build file": {
			edits: map[string]string{"internal/cli/env.go": "//go:build ignore\n\n" + pkg("cli", `var _ = sys.Getenv("HOME")`, "sys "+q("os"))},
			want:  "environment read",
		},
		"hook pointer write": {
			edits: map[string]string{"internal/cli/hook.go": pkg("cli", `func init() { p := &during; *p = func(string) {} }`)},
			want:  "hook",
		},
		"hook RangeStmt": {
			edits: map[string]string{"internal/cli/hook.go": pkg("cli", `func init() { for _, during = range []func(string){nil} {} }`)},
			want:  "hook",
		},
		"Guard type alias literal outside open": {
			edits: map[string]string{"internal/netguard/more.go": pkg("netguard", `type G = Guard; func other() *G { return &G{} }`)},
			want:  "outside the constructor",
		},
		"Guard type alias new(G)": {
			edits: map[string]string{"internal/netguard/more.go": pkg("netguard", `type G = Guard; func other() *G { return new(G) }`)},
			want:  "outside the constructor",
		},
		"Guard elided slice literal outside open": {
			edits: map[string]string{"internal/netguard/more.go": pkg("netguard", `func other() []Guard { return []Guard{{permit: nil}} }`)},
			want:  "outside the constructor",
		},
		"Guard override field via (*p).permit": {
			edits: map[string]string{"internal/netguard/more.go": pkg("netguard", `func loosen(g *Guard) { p := &g; (*p).permit = nil }`)},
			want:  "permit",
		},
		"Guard override field via &g.port pointer": {
			edits: map[string]string{"internal/netguard/more.go": pkg("netguard", `func loosen(g *Guard) { p := &g.port; *p = 1 }`)},
			want:  "port",
		},
		"Guard override field via RangeStmt": {
			edits: map[string]string{"internal/netguard/more.go": pkg("netguard", `func loosen(g *Guard) { for _, g.port = range []uint16{1} {} }`)},
			want:  "port",
		},
		"Guard type alias in windows-only file": {
			edits: map[string]string{"internal/netguard/x_windows.go": pkg("netguard", `type G = Guard; func other() *G { return &G{port: 1} }`)},
			want:  "outside the constructor",
		},
		"open ValueSpec var resolver": {
			edits: ctorEdit("resolver := run.Settings().Resolver", `var resolver = "127.0.0.1:5353"`),
			want:  "resolver",
		},
		"open ValueSpec var run": {
			edits: ctorEdit("\treturn &Guard", "\tvar run = authRun{}\n\treturn &Guard"),
			want:  "authorised run",
		},
		"open RangeStmt resolver": {
			edits: ctorEdit("\treturn &Guard", "\tfor _, resolver = range []string{\"127.0.0.1:5353\"} {}\n\treturn &Guard"),
			want:  "resolver",
		},
		"open RangeStmt run": {
			edits: ctorEdit("\treturn &Guard", "\tfor _, run = range []authRun{{}} {}\n\treturn &Guard"),
			want:  "authorised run",
		},
		"open pointer write run": {
			edits: ctorEdit("\treturn &Guard", "\tp := &run; *p = authRun{}\n\treturn &Guard"),
			want:  "authorised run",
		},
		"open pointer write resolver": {
			edits: ctorEdit("\treturn &Guard", "\tp := &resolver; *p = \"127.0.0.1:5353\"\n\treturn &Guard"),
			want:  "resolver",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			v, err := Check(writeModule(t, c.edits), defaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.ToLower(strings.Join(v, "\n")), c.want) {
				t.Fatalf("want %q, got %v", c.want, v)
			}
		})
	}
}

func TestChecksBoundaryBypassRegression(t *testing.T) {
	t.Run("intermediate go.mod in internal/checks with check package", func(t *testing.T) {
		root := writeModule(t, boundaryModule(nil))
		if err := os.WriteFile(filepath.Join(root, "internal/checks/go.mod"), []byte("module sub\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if v, err := Check(root, defaultConfig()); err == nil && len(v) == 0 {
			t.Fatal("accepted intermediate internal/checks/go.mod")
		}
	})

	t.Run("intermediate go.mod in internal/checks with no go files", func(t *testing.T) {
		root := writeModule(t, nil)
		if err := os.MkdirAll(filepath.Join(root, "internal/checks"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "internal/checks/go.mod"), []byte("module sub\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if v, err := Check(root, defaultConfig()); err == nil && len(v) == 0 {
			t.Fatal("accepted empty internal/checks/go.mod")
		}
	})

	t.Run("internal/hostname pinned imports", func(t *testing.T) {
		if v := violations(t, map[string]string{
			"internal/hostname/h.go": pkg("hostname", "", q("os")),
		}); !contains(v, "pinned list") {
			t.Fatalf("expected pinned list violation, got %q", v)
		}
		if v := violations(t, map[string]string{
			"internal/hostname/h.go": pkg("hostname", "", q("errors"), q("net/netip"), q("strings"), q("golang.org/x/net/idna")),
		}); v != "" {
			t.Fatalf("approved hostname imports refused: %q", v)
		}
	})

	for _, ext := range []string{".hxx", ".mm"} {
		t.Run("native extension "+ext, func(t *testing.T) {
			if v := violations(t, map[string]string{
				"internal/checks/web/x" + ext: "int x;",
			}); !contains(v, "native source") {
				t.Fatalf("accepted native %s: %q", ext, v)
			}
		})
	}

	t.Run("cgo export tab directive", func(t *testing.T) {
		if v := violations(t, map[string]string{
			"internal/helper/exp.go": pkg("helper", "//export\tMyFunc\nfunc MyFunc() {}"),
		}); !contains(v, "directive") {
			t.Fatalf("accepted //export\\t: %q", v)
		}
	})

	t.Run("TypeAssertExpr write to foreign package var", func(t *testing.T) {
		g := q("fx/internal/netguard")
		for name, body := range map[string]string{
			"slice element": `netguard.Any.([]int)[0] = 1`,
			"address":       `_ = &netguard.Any.(*int)`,
		} {
			v := violations(t, map[string]string{
				"internal/checks/web/bad.go": pkg("web", "func f() { "+body+" }", g),
			})
			if !contains(v, "writes") {
				t.Errorf("%s: %q", name, v)
			}
		}
	})

	t.Run("mutating Pure stdlib calls on foreign package var", func(t *testing.T) {
		ng := pkg("netguard", `
type Handle struct{}
type Response struct{ C net.Conn }
var Table = []int{2, 1}
var Map = map[string]int{"a": 1}`, q("net"), q("syscall"), q("os"))
		g := q("fx/internal/netguard")
		for name, file := range map[string]string{
			"slices.Sort":         pkg("web", `func f() { slices.Sort(netguard.Table) }`, g, q("slices")),
			"slices.Reverse":      pkg("web", `func f() { slices.Reverse(netguard.Table) }`, g, q("slices")),
			"aliased slices.Sort": pkg("web", `func f() { sl.Sort(netguard.Table) }`, g, "sl "+q("slices")),
			"maps.Copy":           pkg("web", `func f() { maps.Copy(netguard.Map, map[string]int{"b": 2}) }`, g, q("maps")),
			"append":              pkg("web", `func f() { _ = append(netguard.Table, 3) }`, g),
		} {
			v := violations(t, map[string]string{
				"internal/netguard/api.go":   ng,
				"internal/checks/web/bad.go": file,
			})
			if !contains(v, "writes") {
				t.Errorf("%s: %q", name, v)
			}
		}

		// Local slices/maps mutations remain permitted.
		okFile := pkg("web", `
func f() {
	s := []int{2, 1}
	slices.Sort(s)
	slices.Reverse(s)
	s = append(s, 3)
	m := map[string]int{}
	maps.Copy(m, map[string]int{"a": 1})
	_ = s
}`, q("slices"), q("maps"))
		if v := violations(t, map[string]string{"internal/checks/web/ok.go": okFile}); v != "" {
			t.Fatalf("local Pure mutations refused: %q", v)
		}
	})
}
