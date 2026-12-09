// Command boundarycheck verifies, structurally, that nothing meant only for
// fixtures and tests can be reached from the shipped command (M2-0 P2, IG-M2P-07).
//
// It inspects source (the dependency check is scripts/release/verify-boundary.sh, because
// ADR-0002 keeps os/exec out of every non-test file); it does not rely on symbol names in a
// binary (inlining can remove them). It performs no network I/O. Usage:
//
//	boundarycheck [-root DIR]
//
// The tools directory (this command and its like) is not part of the shipped
// command and is not scanned. Exit status 1 and one line per violation on failure.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type config struct {
	MainPackage      string   // the shipped command
	FixtureTag       string   // the only build tag that may add fixture code
	ApprovedFixtures []string // the only files the tag may add, relative to the root
	GuardDir         string   // directory holding the guard
	GuardType        string   // its struct type
	OverrideFields   []string // fields a fixture may replace; set only by the constructor in production
	Constructors     []string // functions allowed to set them
	Hooks            []string // package variables only tests or the fixture build may assign
	EnvAllowed       []string // production files that may read the environment
	ForbiddenImports []string
	ForbiddenEnv     []string // string prefixes that name fixture switches
	FixtureName      *regexp.Regexp
}

func defaultConfig() config {
	return config{
		MainPackage:      "./cmd/infraguard",
		FixtureTag:       "infraguard_testchecks",
		ApprovedFixtures: []string{"internal/cli/checks_testhook.go"},
		GuardDir:         "internal/netguard",
		GuardType:        "Guard",
		OverrideFields:   []string{"permit", "port", "roots"},
		Constructors:     []string{"open"},
		Hooks:            []string{"during", "duringAudit", "checksFor"},
		EnvAllowed:       []string{"internal/netguard/guard.go", "cmd/infraguard/main.go"},
		ForbiddenImports: []string{"testing", "net/http/httptest", "testing/iotest", "testing/fstest", "testing/quick"},
		ForbiddenEnv:     []string{"INFRAGUARD_TEST", "INFRAGUARD_FIXTURE"},
		FixtureName:      regexp.MustCompile(`(?i)(fixture|fortest|testonly)`),
	}
}

func main() {
	root := flag.String("root", ".", "module root")
	flag.Parse()
	v, err := Check(*root, defaultConfig())
	if err != nil {
		fmt.Fprintln(os.Stderr, "boundarycheck:", err)
		os.Exit(2)
	}
	for _, line := range v {
		fmt.Println("VIOLATION:", line)
	}
	if len(v) > 0 {
		fmt.Printf("boundarycheck: %d violation(s)\n", len(v))
		os.Exit(1)
	}
	fmt.Println("boundarycheck: production boundary holds")
}

// Check returns every violation found under root, sorted.
func Check(root string, c config) ([]string, error) {
	var out []string
	dirs, err := goDirs(root)
	if err != nil {
		return nil, err
	}
	production := map[string]bool{} // files in a default build of any supported OS
	approved := map[string]bool{}
	for _, f := range c.ApprovedFixtures {
		approved[f] = true
	}
	for _, d := range dirs {
		def := map[string]bool{}
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, f := range buildFiles(d, goos, nil) {
				def[f] = true
				production[f] = true
			}
		}
		for _, f := range buildFiles(d, "linux", []string{c.FixtureTag}) {
			if def[f] {
				continue
			}
			rel := relSlash(root, f)
			if !approved[rel] {
				out = append(out, fmt.Sprintf("%s: not an approved fixture file, yet the %s build tag adds it", rel, c.FixtureTag))
			}
		}
	}
	for f := range approved {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			continue
		}
		if production[filepath.Join(root, f)] {
			out = append(out, fmt.Sprintf("%s: approved fixture file is not gated by the %s build tag; it is in the production build", f, c.FixtureTag))
		}
	}
	fset := token.NewFileSet()
	var files []string
	for f := range production {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		rel := relSlash(root, f)
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		out = append(out, inspect(fset, af, rel, c)...)
	}
	sort.Strings(out)
	return out, nil
}

func inspect(fset *token.FileSet, af *ast.File, rel string, c config) []string {
	var out []string
	at := func(n ast.Node) string { return fmt.Sprintf("%s:%d", rel, fset.Position(n.Pos()).Line) }
	in := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	for _, im := range af.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if in(c.ForbiddenImports, p) {
			out = append(out, fmt.Sprintf("%s: production code imports %s", at(im), p))
		}
	}
	guard := strings.HasPrefix(rel, c.GuardDir+"/")
	var funcs []string // enclosing function names
	ast.Inspect(af, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if c.FixtureName.MatchString(n.Name.Name) {
				out = append(out, fmt.Sprintf("%s: fixture-named function %s in production code", at(n), n.Name.Name))
			}
			funcs = append(funcs, n.Name.Name)
			if n.Body != nil {
				ast.Inspect(n.Body, func(m ast.Node) bool { return walk(m, rel, guard, n.Name.Name, c, at, in, &out) })
			}
			funcs = funcs[:len(funcs)-1]
			return false
		case *ast.GenDecl:
			for _, s := range n.Specs {
				switch s := s.(type) {
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if c.FixtureName.MatchString(name.Name) {
							out = append(out, fmt.Sprintf("%s: fixture-named variable %s in production code", at(s), name.Name))
						}
					}
					for _, v := range s.Values {
						ast.Inspect(v, func(m ast.Node) bool { return walk(m, rel, guard, "", c, at, in, &out) })
					}
				case *ast.TypeSpec:
					if c.FixtureName.MatchString(s.Name.Name) {
						out = append(out, fmt.Sprintf("%s: fixture-named type %s in production code", at(s), s.Name.Name))
					}
				}
			}
			return false
		}
		return true
	})
	return out
}

var envCalls = map[string]bool{"Getenv": true, "LookupEnv": true, "Environ": true, "ExpandEnv": true, "Expand": true}

func walk(n ast.Node, rel string, guard bool, fn string, c config, at func(ast.Node) string, in func([]string, string) bool, out *[]string) bool {
	switch n := n.(type) {
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			s, _ := strconv.Unquote(n.Value)
			for _, p := range c.ForbiddenEnv {
				if strings.Contains(s, p) {
					*out = append(*out, fmt.Sprintf("%s: production code names the fixture switch %q", at(n), s))
				}
			}
		}
	case *ast.CallExpr:
		if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "os" && envCalls[sel.Sel.Name] && !in(c.EnvAllowed, rel) {
				*out = append(*out, fmt.Sprintf("%s: environment read os.%s outside the approved files", at(n), sel.Sel.Name))
			}
		}
	case *ast.AssignStmt:
		for _, l := range n.Lhs {
			switch l := l.(type) {
			case *ast.Ident:
				if n.Tok != token.DEFINE && in(c.Hooks, l.Name) {
					*out = append(*out, fmt.Sprintf("%s: production code assigns the test hook %s", at(n), l.Name))
				}
			case *ast.SelectorExpr:
				if guard && in(c.OverrideFields, l.Sel.Name) && !in(c.Constructors, fn) {
					*out = append(*out, fmt.Sprintf("%s: production code sets the fixture override %s outside %v", at(n), l.Sel.Name, c.Constructors))
				}
			}
		}
	case *ast.CompositeLit:
		if id, ok := n.Type.(*ast.Ident); ok && guard && id.Name == c.GuardType && !in(c.Constructors, fn) {
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && in(c.OverrideFields, k.Name) {
						*out = append(*out, fmt.Sprintf("%s: production code builds a %s with the fixture override %s outside %v", at(n), c.GuardType, k.Name, c.Constructors))
					}
				}
			}
		}
	}
	return true
}

func goDirs(root string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			if p != root && (strings.HasPrefix(n, ".") || relSlash(root, p) == "tools" || n == "testdata" || n == "vendor" || n == "evidence" || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") {
			if dir := filepath.Dir(p); len(dirs) == 0 || dirs[len(dirs)-1] != dir {
				dirs = append(dirs, dir)
			}
		}
		return nil
	})
	return dirs, err
}

// buildFiles returns the non-test Go files of dir for a target and tags.
func buildFiles(dir, goos string, tags []string) []string {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled, ctx.BuildTags, ctx.ToolTags, ctx.ReleaseTags = goos, "amd64", false, tags, nil, nil
	if goos == "darwin" {
		ctx.GOARCH = "arm64"
	}
	p, err := ctx.ImportDir(dir, 0)
	if err != nil && p == nil {
		return nil
	}
	var out []string
	for _, f := range p.GoFiles {
		out = append(out, filepath.Join(dir, f))
	}
	return out
}

func relSlash(root, p string) string {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}
