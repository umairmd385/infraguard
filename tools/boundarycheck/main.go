// Command boundarycheck verifies, structurally, that nothing meant only for
// fixtures and tests can be reached from the shipped command (M2-0 P2, IG-M2P-07,
// IG-M2-P2-H04, H05).
//
// It inspects source for every supported release configuration; the dependency
// check is scripts/release/verify-boundary.sh, because ADR-0002 keeps os/exec out
// of every non-test file but those of internal/collect (ADR-0015). It does not rely on symbol names in a binary (inlining
// can remove them) and performs no network I/O. It is syntactic: reflection,
// unsafe and wrapper packages are P7. Usage:
//
//	boundarycheck [-root DIR]
//
// The tools directory is not part of the shipped command and is not scanned.
// Exit status 1 and one line per violation; 2 if the source inventory could not
// be completed.
package main

import (
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

type target struct{ goos, goarch string }

type config struct {
	Targets          []target // every supported release configuration, each with and without cgo
	FixtureTag       string   // the only build tag that may add fixture code
	ApprovedFixtures []string // the only files the tag may add, relative to the root

	GuardDir        string            // directory holding the guard
	GuardType       string            // its struct type
	Constructor     string            // the one function that may build it
	RunParameter    string            // the authorised run the constructor receives
	Approved        map[string]string // field values the constructor must use, exactly
	ResolverVar     string            // the constructor's resolver variable
	ResolverSources []string          // the only expressions it may be assigned from
	OverrideFields  []string          // sensitive fields: never assigned in production, gated in tests
	Gate            string            // the test helper that requires isolation

	capability // the boundary of native check packages

	HookDir          string
	Hooks            []string // package variables with inert initialisers; only tests or the fixture build assign them
	EnvAllowed       []string // production files that may read the environment
	ForbiddenImports []string
	ForbiddenEnv     []string // string prefixes that name fixture switches
	FixtureName      *regexp.Regexp
}

func defaultConfig() config {
	return config{
		Targets:          []target{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "arm64"}, {"windows", "amd64"}},
		FixtureTag:       "infraguard_testchecks",
		ApprovedFixtures: []string{"internal/cli/checks_testhook.go"},
		GuardDir:         "internal/netguard",
		GuardType:        "Guard",
		Constructor:      "open",
		RunParameter:     "run",
		Approved:         map[string]string{"permit": "run.ScopePermitsAll", "port": "443", "roots": "trust.pool", "resolver": "resolver"},
		ResolverVar:      "resolver",
		ResolverSources:  []string{"run.Settings().Resolver", "systemResolver()"},
		OverrideFields:   []string{"permit", "port", "roots", "resolver"},
		Gate:             "requireIsolatedFixture",
		capability:       capabilities(),
		HookDir:          "internal/cli",
		Hooks:            []string{"during", "duringAudit", "checksFor", "expectFor"},
		EnvAllowed:       []string{"internal/netguard/guard.go", "cmd/infraguard/main.go"},
		ForbiddenImports: []string{"testing", "net/http/httptest", "testing/iotest", "testing/fstest", "testing/quick"},
		ForbiddenEnv:     []string{"INFRAGUARD_TEST", "INFRAGUARD_FIXTURE"},
		FixtureName:      regexp.MustCompile(`(?i)(fixture|fortest|testonly)`),
	}
}

func main() {
	root := flag.String("root", ".", "module root")
	flag.Parse()
	c := defaultConfig()
	v, err := Check(*root, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "boundarycheck: the source inventory is incomplete:", err)
		os.Exit(2)
	}
	for _, line := range v {
		fmt.Println("VIOLATION:", line)
	}
	if len(v) > 0 {
		fmt.Printf("boundarycheck: %d violation(s)\n", len(v))
		os.Exit(1)
	}
	var names []string
	for _, t := range c.Targets {
		names = append(names, t.goos+"/"+t.goarch)
	}
	fmt.Println("boundarycheck: production boundary holds for", strings.Join(names, ", "), "(cgo on and off)")
	n, err := checkPackageCount(*root, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "boundarycheck:", err)
		os.Exit(2)
	}
	fmt.Printf("boundarycheck: %d check package(s) under %s, every build variant read\n", n, c.CheckDir)
}

type pendingViolation struct {
	rel string
	msg string
}

type checker struct {
	c                   config
	fset                *token.FileSet
	out                 []string
	literals            int            // Guard literals found in the constructor
	hooks               map[string]int // hook declarations found
	closure             map[string][]string
	typeChecked         map[string]bool
	pendingChecksWrites []pendingViolation

	checkCount int // check packages found
}

// Check returns every violation found under root, sorted. An error means the
// source inventory could not be completed; that is never a pass.
func Check(root string, c config) ([]string, error) {
	k := &checker{c: c, fset: token.NewFileSet(), hooks: map[string]int{}, typeChecked: map[string]bool{}}
	dirs, files, err := goSources(root)
	if err != nil {
		return nil, err
	}
	production, fixtureBuild := map[string]bool{}, map[string]bool{}
	for _, d := range dirs {
		for _, t := range c.Targets {
			for _, cgo := range []bool{false, true} {
				for tags, into := range map[string]map[string]bool{"": production, c.FixtureTag: fixtureBuild} {
					found, err := buildFiles(d, t, cgo, tags)
					if err != nil {
						return nil, fmt.Errorf("%s for %s/%s: %w", relSlash(root, d), t.goos, t.goarch, err)
					}
					for _, f := range found {
						into[f] = true
					}
				}
			}
		}
	}
	for _, f := range files {
		rel := relSlash(root, f)
		approved := slices.Contains(c.ApprovedFixtures, rel)
		switch {
		case approved && production[f]:
			k.out = append(k.out, fmt.Sprintf("%s: approved fixture file is not gated by the %s build tag; it is in the production build", rel, c.FixtureTag))
		case !approved && !production[f] && fixtureBuild[f]:
			k.out = append(k.out, fmt.Sprintf("%s: not an approved fixture file, yet the %s build tag adds it", rel, c.FixtureTag))
		case !production[f] && !fixtureBuild[f]:
			k.out = append(k.out, fmt.Sprintf("%s: in no supported build configuration, so it was not covered", rel))
		}
		// Every file outside the approved fixtures is inspected, built or not.
		if approved && !production[f] {
			continue
		}
		af, err := parser.ParseFile(k.fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		k.inspect(af, rel)
	}
	if has(root, c.GuardDir) && k.literals != 1 {
		k.out = append(k.out, fmt.Sprintf("%s: the constructor %s must build exactly one %s literal, found %d", c.GuardDir, c.Constructor, c.GuardType, k.literals))
	}
	if has(root, c.HookDir) {
		for _, h := range c.Hooks {
			if k.hooks[h] != 1 {
				k.out = append(k.out, fmt.Sprintf("%s: the test hook %s must be declared exactly once, found %d", c.HookDir, h, k.hooks[h]))
			}
		}
	}
	if err := k.testGates(root); err != nil {
		return nil, err
	}
	if err := k.checkPackages(root); err != nil {
		return nil, err
	}
	if err := k.checkTypes(root, dirs); err != nil {
		return nil, err
	}
	for _, p := range k.pendingChecksWrites {
		if !k.typeChecked[p.rel] {
			k.out = append(k.out, p.msg)
		}
	}
	sort.Strings(k.out)
	return slices.Compact(k.out), nil
}

func has(root, dir string) bool {
	_, err := os.Stat(filepath.Join(root, dir))
	return err == nil
}

func (k *checker) report(n ast.Node, rel, format string, args ...any) {
	k.out = append(k.out, fmt.Sprintf("%s:%d: ", rel, k.fset.Position(n.Pos()).Line)+fmt.Sprintf(format, args...))
}

func (k *checker) inspect(af *ast.File, rel string) {
	osNames := map[string]bool{}
	dotOS := false
	for _, im := range af.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if slices.Contains(k.c.ForbiddenImports, p) {
			k.report(im, rel, "production code imports %s", p)
		}
		if p == "os" {
			name := "os"
			if im.Name != nil {
				name = im.Name.Name
			}
			switch name {
			case ".":
				dotOS = true
			case "_":
			default:
				osNames[name] = true
			}
		}
	}
	guard := strings.HasPrefix(rel, k.c.GuardDir+"/")
	for _, d := range af.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if k.c.FixtureName.MatchString(d.Name.Name) {
				k.report(d, rel, "fixture-named function %s in production code", d.Name.Name)
			}
			constructor := guard && d.Recv == nil && d.Name.Name == k.c.Constructor
			ast.Inspect(d, func(n ast.Node) bool { k.walk(n, rel, guard, constructor, osNames, dotOS); return true })
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.ValueSpec:
					for i, name := range s.Names {
						if k.c.FixtureName.MatchString(name.Name) {
							k.report(s, rel, "fixture-named variable %s in production code", name.Name)
						}
						if strings.HasPrefix(rel, k.c.HookDir+"/") && slices.Contains(k.c.Hooks, name.Name) {
							k.hooks[name.Name]++
							if i >= len(s.Values) || !inert(s.Values[i]) {
								k.report(s, rel, "the test hook %s must have an inert initialiser (an empty function, or one that returns nil)", name.Name)
							}
						}
					}
				case *ast.TypeSpec:
					if k.c.FixtureName.MatchString(s.Name.Name) {
						k.report(s, rel, "fixture-named type %s in production code", s.Name.Name)
					}
				}
			}
			ast.Inspect(d, func(n ast.Node) bool { k.walk(n, rel, guard, false, osNames, dotOS); return true })
		}
	}
	if guard {
		for _, d := range af.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == k.c.Constructor {
				k.constructor(fn, rel)
			}
		}
	}
}

// inert reports whether e is a function literal that does nothing.
func inert(e ast.Expr) bool {
	f, ok := e.(*ast.FuncLit)
	if !ok {
		return false
	}
	if len(f.Body.List) == 0 {
		return true
	}
	r, ok := f.Body.List[0].(*ast.ReturnStmt)
	return ok && len(f.Body.List) == 1 && len(r.Results) == 1 && types.ExprString(r.Results[0]) == "nil"
}

var envCalls = map[string]bool{"Getenv": true, "LookupEnv": true, "Environ": true, "ExpandEnv": true, "Expand": true}

func (k *checker) isGuard(e ast.Expr) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && id.Name == k.c.GuardType
}

func (k *checker) walk(n ast.Node, rel string, guard, constructor bool, osNames map[string]bool, dotOS bool) {
	checkWritten := func(e ast.Expr, isDefine bool) {
		for cur := ast.Unparen(e); cur != nil; {
			switch l := cur.(type) {
			case *ast.Ident:
				if !isDefine && slices.Contains(k.c.Hooks, l.Name) {
					k.report(n, rel, "production code assigns the test hook %s", l.Name)
				}
				return
			case *ast.SelectorExpr:
				if guard && slices.Contains(k.c.OverrideFields, l.Sel.Name) {
					k.report(n, rel, "production code assigns the sensitive field %s; only the constructor's literal may set it", l.Sel.Name)
					return
				}
				cur = l.X
			case *ast.ParenExpr:
				cur = l.X
			case *ast.StarExpr:
				cur = l.X
			case *ast.IndexExpr:
				cur = l.X
			case *ast.SliceExpr:
				cur = l.X
			case *ast.TypeAssertExpr:
				cur = l.X
			default:
				return
			}
		}
	}
	switch n := n.(type) {
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			s, _ := strconv.Unquote(n.Value)
			for _, p := range k.c.ForbiddenEnv {
				if strings.Contains(s, p) {
					k.report(n, rel, "production code names the fixture switch %q", s)
				}
			}
		}
	case *ast.SelectorExpr:
		if pkg, ok := ast.Unparen(n.X).(*ast.Ident); ok && osNames[pkg.Name] && envCalls[n.Sel.Name] && !slices.Contains(k.c.EnvAllowed, rel) {
			k.report(n, rel, "environment read os.%s outside the approved files", n.Sel.Name)
		}
	case *ast.Ident:
		if dotOS && envCalls[n.Name] && !slices.Contains(k.c.EnvAllowed, rel) {
			k.report(n, rel, "environment read os.%s outside the approved files", n.Name)
		}
	case *ast.AssignStmt:
		for _, l := range n.Lhs {
			checkWritten(l, n.Tok == token.DEFINE)
		}
	case *ast.RangeStmt:
		if n.Tok == token.ASSIGN {
			checkWritten(n.Key, false)
			checkWritten(n.Value, false)
		}
	case *ast.IncDecStmt:
		checkWritten(n.X, false)
	case *ast.UnaryExpr:
		if n.Op == token.AND {
			checkWritten(n.X, false)
		}
	case *ast.CompositeLit:
		if guard && !constructor && k.isGuard(n.Type) {
			k.report(n, rel, "a %s is built outside the constructor %s", k.c.GuardType, k.c.Constructor)
		}
	case *ast.CallExpr:
		if f, ok := ast.Unparen(n.Fun).(*ast.Ident); ok {
			if guard && !constructor && f.Name == "new" && len(n.Args) == 1 && k.isGuard(n.Args[0]) {
				k.report(n, rel, "a %s is built outside the constructor %s", k.c.GuardType, k.c.Constructor)
			}
			if len(n.Args) > 0 && (f.Name == "copy" || f.Name == "delete" || f.Name == "clear" || f.Name == "append") {
				checkWritten(n.Args[0], false)
			}
		}
	case *ast.ValueSpec:
		if guard && n.Type != nil && k.isGuard(n.Type) {
			k.report(n, rel, "a %s value is declared outside the constructor", k.c.GuardType)
		}
	}
}

// constructor checks what the one permitted constructor builds.
func (k *checker) constructor(fn *ast.FuncDecl, rel string) {
	run := false
	for _, f := range fn.Type.Params.List {
		for _, n := range f.Names {
			run = run || n.Name == k.c.RunParameter
		}
	}
	if !run {
		k.report(fn, rel, "the constructor does not receive the authorised run as %q", k.c.RunParameter)
	}
	if fn.Body == nil {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if name.Name == k.c.RunParameter {
					k.report(n, rel, "the constructor replaces the authorised run")
				}
				if name.Name == k.c.ResolverVar {
					if i >= len(n.Values) {
						k.report(n, rel, "the resolver is not initialized from the validated configuration path")
					} else if got := types.ExprString(n.Values[i]); !slices.Contains(k.c.ResolverSources, got) {
						k.report(n, rel, "the resolver is taken from %s, not from the validated configuration path", got)
					}
				}
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				id, ok := ast.Unparen(l).(*ast.Ident)
				if !ok {
					continue
				}
				if id.Name == k.c.RunParameter {
					k.report(n, rel, "the constructor replaces the authorised run")
				}
				if id.Name == k.c.ResolverVar {
					rhs := n.Rhs[min(i, len(n.Rhs)-1)]
					if got := types.ExprString(rhs); !slices.Contains(k.c.ResolverSources, got) {
						k.report(n, rel, "the resolver is taken from %s, not from the validated configuration path", got)
					}
				}
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{n.Key, n.Value} {
				if id, ok := ast.Unparen(e).(*ast.Ident); ok {
					if id.Name == k.c.RunParameter {
						k.report(n, rel, "the constructor replaces the authorised run")
					}
					if id.Name == k.c.ResolverVar {
						k.report(n, rel, "the resolver is taken from range, not from the validated configuration path")
					}
				}
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				if id, ok := unwrapWritable(n.X).(*ast.Ident); ok {
					if id.Name == k.c.RunParameter {
						k.report(n, rel, "the constructor replaces the authorised run")
					}
					if id.Name == k.c.ResolverVar {
						k.report(n, rel, "the resolver may not have its address taken")
					}
				}
			}
		case *ast.CompositeLit:
			if !k.isGuard(n.Type) {
				return true
			}
			k.literals++
			set := map[string]string{}
			for _, e := range n.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					k.report(n, rel, "the %s literal must be keyed", k.c.GuardType)
					return true
				}
				set[types.ExprString(kv.Key)] = types.ExprString(kv.Value)
			}
			for _, field := range k.c.OverrideFields {
				got, present := set[field]
				want, approved := k.c.Approved[field]
				switch {
				case approved && got != want:
					k.report(n, rel, "the constructor must set %s to %s, found %q", field, want, got)
				case !approved && present:
					k.report(n, rel, "the constructor must not set %s", field)
				}
			}
		}
		return true
	})
}

type gate struct {
	at   token.Pos
	body *ast.BlockStmt
}

// gates finds the places where the gate certainly runs: a plain call statement
// directly in a function body (the function's own, or a function literal's). A
// gate that is conditional, deferred, in a loop, a block or a goroutine does not
// count. This is a restrictive pattern, not control-flow analysis.
func (k *checker) gates(fn *ast.FuncDecl) []gate {
	var out []gate
	direct := func(body *ast.BlockStmt) {
		for _, s := range body.List {
			if e, ok := s.(*ast.ExprStmt); ok {
				if call, ok := e.X.(*ast.CallExpr); ok && types.ExprString(call.Fun) == k.c.Gate {
					out = append(out, gate{call.Pos(), body})
					return
				}
			}
		}
	}
	direct(fn.Body)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if f, ok := n.(*ast.FuncLit); ok {
			direct(f.Body)
		}
		return true
	})
	return out
}

// testGates requires that the isolation gate executes before every sensitive
// override in the guard's test files: it must be a plain statement, earlier in a
// function body that also encloses the override.
func (k *checker) testGates(root string) error {
	matches, err := filepath.Glob(filepath.Join(root, k.c.GuardDir, "*_test.go"))
	if err != nil {
		return err
	}
	for _, f := range matches {
		af, err := parser.ParseFile(k.fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel := relSlash(root, f)
		for _, d := range af.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			gates := k.gates(fn)
			ungated := func(n ast.Node, field string) {
				for _, g := range gates {
					if g.at < n.Pos() && n.Pos() < g.body.End() {
						return
					}
				}
				k.report(n, rel, "a test overrides %s without the isolation gate %s executing before it", field, k.c.Gate)
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for _, l := range n.Lhs {
						if s, ok := l.(*ast.SelectorExpr); ok && slices.Contains(k.c.OverrideFields, s.Sel.Name) {
							ungated(n, s.Sel.Name)
						}
					}
				case *ast.CompositeLit:
					if !k.isGuard(n.Type) {
						return true
					}
					for _, e := range n.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok && slices.Contains(k.c.OverrideFields, types.ExprString(kv.Key)) {
							ungated(n, types.ExprString(kv.Key))
						}
					}
				}
				return true
			})
		}
	}
	return nil
}

// goSources returns the directories holding Go files and every non-test Go file
// the toolchain would consider.
func goSources(root string) (dirs, files []string, err error) {
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		n := d.Name()
		if d.IsDir() {
			if p != root && (strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") || relSlash(root, p) == "tools" || n == "testdata" || n == "vendor" || n == "evidence" || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// the walk does not follow one, so what it leads to would be missed
			if st, err := os.Stat(p); err != nil || st.IsDir() {
				return fmt.Errorf("%s: a symbolic link cannot be inventoried", relSlash(root, p))
			}
		}
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") {
			return nil
		}
		files = append(files, p)
		if dir := filepath.Dir(p); !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
		return nil
	})
	return dirs, files, err
}

// buildFiles returns the non-test files of dir that the pinned toolchain builds
// for a target.
func buildFiles(dir string, t target, cgo bool, tag string) ([]string, error) {
	ctx := targetContext(t, cgo, tag)
	p, err := ctx.ImportDir(dir, 0)
	var none *build.NoGoError
	if err != nil && !errors.As(err, &none) {
		return nil, err
	}
	var out []string
	for _, f := range append(append([]string{}, p.GoFiles...), p.CgoFiles...) {
		out = append(out, filepath.Join(dir, f))
	}
	if len(p.InvalidGoFiles) > 0 {
		return nil, fmt.Errorf("unreadable source: %v", p.InvalidGoFiles)
	}
	return out, nil
}

func relSlash(root, p string) string {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}
