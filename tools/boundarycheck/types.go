package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

type variantKey struct {
	goos   string
	goarch string
	cgo    bool
}

type loadedPkg struct {
	pkg   *types.Package
	files []*ast.File
	info  *types.Info
}

type stdlibEntry struct {
	mu   sync.Mutex
	pkgs map[string]*types.Package
}

var (
	stdlibCache       sync.Map // variantKey -> *stdlibEntry
	extCache          sync.Map // variantKey -> *stdlibEntry
	modCache          sync.Map // [32]byte sha256(go.mod) -> map[string]string
	importingSentinel types.Package
)

func getVariantCache(m *sync.Map, key variantKey) *stdlibEntry {
	if v, ok := m.Load(key); ok {
		return v.(*stdlibEntry)
	}
	entry := &stdlibEntry{pkgs: map[string]*types.Package{}}
	actual, _ := m.LoadOrStore(key, entry)
	return actual.(*stdlibEntry)
}

func targetContext(t target, cgo bool, tag string) build.Context {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled, ctx.BuildTags = t.goos, t.goarch, cgo, nil
	if tag != "" {
		ctx.BuildTags = []string{tag}
	}
	tools := map[string]string{"amd64": "amd64.v1", "arm64": "arm64.v8.0"}
	ctx.ToolTags = []string{tools[t.goarch]}
	for _, x := range build.Default.ToolTags {
		if strings.HasPrefix(x, "goexperiment.") {
			ctx.ToolTags = append(ctx.ToolTags, x)
		}
	}
	return ctx
}

// resolveExternalDirs maps external module paths to their on-disk directories
// when go.mod declares external requirements or replacements. It reads go.mod
// and the module cache; it starts no process, because this repository's own
// rule (ADR-0002, ADR-0015) keeps os/exec out of every package but netguard and
// internal/collect. A module that is required and not in the cache, or a
// malformed go.mod, is an error: the inventory is then incomplete and that is
// never a pass. vendor directories and go.work are not read.
func resolveExternalDirs(root, mod string) (map[string]string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(data, []byte("require")) && !bytes.Contains(data, []byte("replace")) {
		return nil, nil
	}
	sum := sha256.Sum256(append([]byte(root+"\x00"), data...))
	if v, ok := modCache.Load(sum); ok {
		return v.(map[string]string), nil
	}
	dirs, err := externalDirsOf(root, mod, data, moduleCache())
	if err != nil {
		return nil, err
	}
	modCache.Store(sum, dirs)
	return dirs, nil
}

// moduleCache is GOMODCACHE, else the first GOPATH entry's pkg/mod, else
// $HOME/go/pkg/mod: the directories the go command itself would choose.
func moduleCache() string {
	if d := os.Getenv("GOMODCACHE"); d != "" {
		return d
	}
	if gp := os.Getenv("GOPATH"); gp != "" {
		return filepath.Join(filepath.SplitList(gp)[0], "pkg", "mod")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "go", "pkg", "mod")
}

// escapeModule is the module cache's spelling of a path: each upper-case letter
// becomes '!' and its lower-case form.
func escapeModule(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// externalDirsOf resolves every required module, and every replacement, to a
// directory that exists.
func externalDirsOf(root, mod string, gomod []byte, cache string) (map[string]string, error) {
	type replacement struct{ to, version string }
	requires, replaces := map[string]string{}, map[string]replacement{}
	block := ""
	for _, raw := range strings.Split(string(gomod), "\n") {
		line, _, _ := strings.Cut(raw, "//")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if block != "" {
			if f[0] == ")" {
				block = ""
				continue
			}
		} else if len(f) >= 2 && f[1] == "(" && (f[0] == "require" || f[0] == "replace") {
			block = f[0]
			continue
		} else if f[0] == "require" || f[0] == "replace" {
			block, f = f[0]+"!", f[1:] // a one-line directive
		} else {
			continue
		}
		switch strings.TrimSuffix(block, "!") {
		case "require":
			if len(f) < 2 {
				return nil, fmt.Errorf("go.mod: malformed require %q", strings.TrimSpace(raw))
			}
			requires[f[0]] = f[1]
		case "replace":
			arrow := slices.Index(f, "=>")
			if arrow < 1 || arrow+1 >= len(f) {
				return nil, fmt.Errorf("go.mod: malformed replace %q", strings.TrimSpace(raw))
			}
			r := replacement{to: f[arrow+1]}
			if arrow+2 < len(f) {
				r.version = f[arrow+2]
			}
			replaces[f[0]] = r
		}
		if strings.HasSuffix(block, "!") {
			block = ""
		}
	}
	dirs := map[string]string{}
	for p, v := range requires {
		if p == mod {
			continue
		}
		dirs[p] = filepath.Join(cache, escapeModule(p)+"@"+v)
	}
	for p, r := range replaces {
		switch {
		case strings.HasPrefix(r.to, "./") || strings.HasPrefix(r.to, "../") || filepath.IsAbs(r.to):
			dirs[p] = filepath.Join(root, r.to)
			if filepath.IsAbs(r.to) {
				dirs[p] = r.to
			}
		case r.version != "":
			dirs[p] = filepath.Join(cache, escapeModule(r.to)+"@"+r.version)
		default:
			return nil, fmt.Errorf("go.mod: replacement of %s names neither a directory nor a version", p)
		}
	}
	for p, d := range dirs {
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("module %s is not at %s", p, d)
		}
	}
	return dirs, nil
}

func matchExternalDir(importPath string, extDirs map[string]string) string {
	bestLen := 0
	bestDir := ""
	for modPath, modDir := range extDirs {
		if importPath == modPath || strings.HasPrefix(importPath, modPath+"/") {
			if len(modPath) > bestLen {
				bestLen = len(modPath)
				sub := strings.TrimPrefix(importPath, modPath)
				bestDir = filepath.Join(modDir, filepath.FromSlash(sub))
			}
		}
	}
	return bestDir
}

type variantLoader struct {
	root    string
	module  string
	fset    *token.FileSet
	ctxt    build.Context
	sizes   types.Sizes
	extDirs map[string]string
	stdlib  map[string]*types.Package
	extPkgs map[string]*types.Package
	pkgs    map[string]*types.Package
	loaded  map[string]*loadedPkg
}

func newVariantLoader(root, module string, fset *token.FileSet, t target, cgo bool, extDirs map[string]string, stdlibSnap, extSnap map[string]*types.Package) *variantLoader {
	return &variantLoader{
		root:    root,
		module:  module,
		fset:    fset,
		ctxt:    targetContext(t, cgo, ""),
		sizes:   types.SizesFor("gc", t.goarch),
		extDirs: extDirs,
		stdlib:  stdlibSnap,
		extPkgs: extSnap,
		pkgs:    map[string]*types.Package{},
		loaded:  map[string]*loadedPkg{},
	}
}

func (l *variantLoader) Import(importPath string) (*types.Package, error) {
	return l.ImportFrom(importPath, "", 0)
}

func (l *variantLoader) ImportFrom(importPath, srcDir string, mode types.ImportMode) (*types.Package, error) {
	if importPath == "unsafe" {
		return types.Unsafe, nil
	}
	if importPath == l.module || strings.HasPrefix(importPath, l.module+"/") {
		dirRel := "."
		if importPath != l.module {
			dirRel = strings.TrimPrefix(importPath, l.module+"/")
		}
		if lp, ok := l.loaded[dirRel]; ok {
			return lp.pkg, nil
		}
		if p, ok := l.pkgs[importPath]; ok {
			if p == &importingSentinel {
				return nil, fmt.Errorf("import cycle through %q", importPath)
			}
			if p != nil {
				return p, nil
			}
		}
		lp, err := l.loadModuleDir(dirRel)
		if err != nil {
			return nil, err
		}
		if lp == nil {
			return nil, fmt.Errorf("no Go files in %q", importPath)
		}
		return lp.pkg, nil
	}
	if extDir := matchExternalDir(importPath, l.extDirs); extDir != "" {
		return l.loadExtDir(importPath, extDir)
	}
	if p, ok := l.stdlib[importPath]; ok {
		if p == &importingSentinel {
			return nil, fmt.Errorf("import cycle through %q", importPath)
		}
		if p != nil {
			return p, nil
		}
	}
	bp, err := l.ctxt.Import(importPath, srcDir, 0)
	if err != nil {
		return nil, err
	}
	if bp.ImportPath == "unsafe" {
		return types.Unsafe, nil
	}
	if p, ok := l.stdlib[bp.ImportPath]; ok {
		if p == &importingSentinel {
			return nil, fmt.Errorf("import cycle through %q", bp.ImportPath)
		}
		if p != nil {
			l.stdlib[importPath] = p
			return p, nil
		}
	}
	p, err := l.loadDepPackage(bp, l.stdlib)
	if err == nil && p != nil {
		l.stdlib[importPath] = p
	}
	return p, err
}

func (l *variantLoader) loadModuleDir(dirRel string) (*loadedPkg, error) {
	if lp, ok := l.loaded[dirRel]; ok {
		return lp, nil
	}
	importPath := l.module
	if dirRel != "." {
		importPath = l.module + "/" + dirRel
	}
	dir := filepath.Join(l.root, filepath.FromSlash(dirRel))
	bp, err := l.ctxt.ImportDir(dir, 0)
	if err != nil {
		if strings.Contains(err.Error(), "no buildable Go source files") {
			return nil, nil
		}
		return nil, err
	}
	filenames := append(append([]string{}, bp.GoFiles...), bp.CgoFiles...)
	if len(filenames) == 0 {
		return nil, nil
	}
	files, err := l.parseFiles(bp.Dir, filenames, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	l.pkgs[importPath] = &importingSentinel
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	conf := types.Config{
		FakeImportC: true,
		Importer:    l,
		Sizes:       l.sizes,
		Error:       func(error) {},
	}
	pkg, _ := conf.Check(importPath, l.fset, files, info)
	if pkg == nil {
		delete(l.pkgs, importPath)
		return nil, fmt.Errorf("failed to create package %q", importPath)
	}
	l.pkgs[importPath] = pkg
	lp := &loadedPkg{pkg: pkg, files: files, info: info}
	l.loaded[dirRel] = lp
	return lp, nil
}

func (l *variantLoader) loadExtDir(importPath, dir string) (*types.Package, error) {
	if p, ok := l.extPkgs[importPath]; ok {
		if p == &importingSentinel {
			return nil, fmt.Errorf("import cycle through %q", importPath)
		}
		if p != nil {
			return p, nil
		}
	}
	bp, err := l.ctxt.ImportDir(dir, 0)
	if err != nil {
		return nil, err
	}
	bp.ImportPath = importPath
	return l.loadDepPackage(bp, l.extPkgs)
}

func (l *variantLoader) loadDepPackage(bp *build.Package, cache map[string]*types.Package) (*types.Package, error) {
	if p, ok := cache[bp.ImportPath]; ok {
		if p == &importingSentinel {
			return nil, fmt.Errorf("import cycle through %q", bp.ImportPath)
		}
		if p != nil {
			return p, nil
		}
	}
	filenames := append(append([]string{}, bp.GoFiles...), bp.CgoFiles...)
	if len(filenames) == 0 {
		return nil, fmt.Errorf("no Go files in %q", bp.ImportPath)
	}
	files, err := l.parseFiles(bp.Dir, filenames, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	cache[bp.ImportPath] = &importingSentinel
	conf := types.Config{
		IgnoreFuncBodies: true,
		FakeImportC:      true,
		Importer:         l,
		Sizes:            l.sizes,
		Error:            func(error) {},
	}
	pkg, _ := conf.Check(bp.ImportPath, l.fset, files, nil)
	if pkg == nil {
		delete(cache, bp.ImportPath)
		return nil, fmt.Errorf("failed to type-check %q", bp.ImportPath)
	}
	cache[bp.ImportPath] = pkg
	return pkg, nil
}

func (l *variantLoader) parseFiles(dir string, filenames []string, mode parser.Mode) ([]*ast.File, error) {
	files := make([]*ast.File, len(filenames))
	for i, name := range filenames {
		f, err := parser.ParseFile(l.fset, filepath.Join(dir, name), nil, mode)
		if err != nil {
			return nil, err
		}
		files[i] = f
	}
	return files, nil
}

// checkTypes runs type-aware checks across every supported build variant.
func (k *checker) checkTypes(root string, dirs []string) error {
	mod, err := modulePath(root)
	if err != nil {
		return err
	}
	extDirs, err := resolveExternalDirs(root, mod)
	if err != nil {
		return err
	}
	relDirs := make([]string, 0, len(dirs))
	for _, d := range dirs {
		relDirs = append(relDirs, relSlash(root, d))
	}
	for _, t := range k.c.Targets {
		for _, cgo := range []bool{false, true} {
			key := variantKey{t.goos, t.goarch, cgo}
			entry := getVariantCache(&stdlibCache, key)
			entry.mu.Lock()
			snap := make(map[string]*types.Package, len(entry.pkgs))
			for p, pkg := range entry.pkgs {
				snap[p] = pkg
			}
			entry.mu.Unlock()

			extEntry := getVariantCache(&extCache, key)
			extEntry.mu.Lock()
			extSnap := make(map[string]*types.Package, len(extEntry.pkgs))
			for p, pkg := range extEntry.pkgs {
				extSnap[p] = pkg
			}
			extEntry.mu.Unlock()

			loader := newVariantLoader(root, mod, k.fset, t, cgo, extDirs, snap, extSnap)
			for _, d := range relDirs {
				lp, err := loader.loadModuleDir(d)
				if err != nil {
					return fmt.Errorf("%s for %s/%s: %w", d, t.goos, t.goarch, err)
				}
				if lp != nil {
					for _, af := range lp.files {
						k.typeChecked[fileRel(root, k.fset, af)] = true
					}
				}
			}

			entry.mu.Lock()
			for p, pkg := range loader.stdlib {
				if pkg != nil && pkg != &importingSentinel && pkg.Complete() {
					entry.pkgs[p] = pkg
				}
			}
			entry.mu.Unlock()

			if len(extDirs) > 0 {
				extEntry.mu.Lock()
				for p, pkg := range loader.extPkgs {
					if pkg != nil && pkg != &importingSentinel && pkg.Complete() {
						extEntry.pkgs[p] = pkg
					}
				}
				extEntry.mu.Unlock()
			}

			k.typeCheckMain(root, loader)
			k.typeCheckPlacement(root, loader)
			k.typeCheckBoundary(loader)
		}
	}
	return nil
}

func fileRel(root string, fset *token.FileSet, f *ast.File) string {
	return relSlash(root, fset.Position(f.Pos()).Filename)
}

func unwrapWritable(e ast.Expr) ast.Expr {
	for e != nil {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.TypeAssertExpr:
			e = x.X
		default:
			return e
		}
	}
	return nil
}

func derefType(t types.Type) types.Type {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		return types.Unalias(p.Elem())
	}
	return t
}

func (k *checker) typeCheckMain(root string, l *variantLoader) {
	// Resolve hook *types.Var objects from HookDir.
	hookVars := map[*types.Var]string{}
	if lp := l.loaded[k.c.HookDir]; lp != nil && lp.pkg != nil {
		for _, h := range k.c.Hooks {
			if obj, ok := lp.pkg.Scope().Lookup(h).(*types.Var); ok {
				hookVars[obj] = h
			}
		}
	}

	// Resolve Guard type and override field *types.Var objects from GuardDir.
	var guardType types.Type
	overrideVars := map[*types.Var]string{}
	if lp := l.loaded[k.c.GuardDir]; lp != nil && lp.pkg != nil {
		if obj := lp.pkg.Scope().Lookup(k.c.GuardType); obj != nil {
			guardType = types.Unalias(obj.Type())
			if st, ok := guardType.Underlying().(*types.Struct); ok {
				for i := range st.NumFields() {
					f := st.Field(i)
					if slices.Contains(k.c.OverrideFields, f.Name()) {
						overrideVars[f] = f.Name()
					}
				}
			}
		}
	}

	variantLiterals := 0
	for dirRel, lp := range l.loaded {
		guard := dirRel == k.c.GuardDir || strings.HasPrefix(dirRel, k.c.GuardDir+"/")
		for _, af := range lp.files {
			rel := fileRel(root, l.fset, af)
			if slices.Contains(k.c.ApprovedFixtures, rel) {
				continue
			}
			for _, d := range af.Decls {
				fn, isFunc := d.(*ast.FuncDecl)
				constructor := guard && isFunc && fn.Recv == nil && fn.Name.Name == k.c.Constructor
				ast.Inspect(d, func(n ast.Node) bool {
					k.typeWalkMain(n, rel, lp.info, guard, constructor, hookVars, guardType, overrideVars)
					return true
				})
				if constructor {
					variantLiterals += k.typeConstructor(fn, rel, lp.info, guardType, overrideVars)
				}
			}
		}
	}
	if has(root, k.c.GuardDir) && variantLiterals != 1 {
		k.out = append(k.out, fmt.Sprintf("%s: the constructor %s must build exactly one %s literal, found %d", k.c.GuardDir, k.c.Constructor, k.c.GuardType, variantLiterals))
	}
}

func varWritten(e ast.Expr, info *types.Info, targets map[*types.Var]string) (*types.Var, string, bool) {
	e = ast.Unparen(e)
	for e != nil {
		switch x := e.(type) {
		case *ast.Ident:
			if v, ok := info.Uses[x].(*types.Var); ok {
				if name, hit := targets[v]; hit {
					return v, name, true
				}
			}
			return nil, "", false
		case *ast.SelectorExpr:
			if sel, ok := info.Selections[x]; ok {
				if v, ok := sel.Obj().(*types.Var); ok {
					if name, hit := targets[v]; hit {
						return v, name, true
					}
				}
			}
			if v, ok := info.Uses[x.Sel].(*types.Var); ok {
				if name, hit := targets[v]; hit {
					return v, name, true
				}
			}
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.TypeAssertExpr:
			e = x.X
		default:
			return nil, "", false
		}
	}
	return nil, "", false
}

func (k *checker) typeWalkMain(n ast.Node, rel string, info *types.Info, guard, constructor bool, hookVars map[*types.Var]string, guardType types.Type, overrideVars map[*types.Var]string) {
	checkWriteExpr := func(e ast.Expr) {
		if _, name, ok := varWritten(e, info, hookVars); ok {
			k.report(n, rel, "production code assigns the test hook %s", name)
		}
		if guard {
			if _, name, ok := varWritten(e, info, overrideVars); ok {
				k.report(n, rel, "production code assigns the sensitive field %s; only the constructor's literal may set it", name)
			}
		}
	}

	switch n := n.(type) {
	case *ast.Ident:
		if !slices.Contains(k.c.EnvAllowed, rel) {
			if fn, ok := info.Uses[n].(*types.Func); ok && fn.Pkg() != nil && fn.Pkg().Path() == "os" && envCalls[fn.Name()] {
				k.report(n, rel, "environment read os.%s outside the approved files", fn.Name())
			}
		}
	case *ast.AssignStmt:
		for _, l := range n.Lhs {
			checkWriteExpr(l)
		}
	case *ast.RangeStmt:
		if n.Tok == token.ASSIGN {
			checkWriteExpr(n.Key)
			checkWriteExpr(n.Value)
		}
	case *ast.IncDecStmt:
		checkWriteExpr(n.X)
	case *ast.UnaryExpr:
		if n.Op == token.AND {
			checkWriteExpr(n.X)
		}
	case *ast.CallExpr:
		if id, ok := ast.Unparen(n.Fun).(*ast.Ident); ok && len(n.Args) > 0 {
			if b, ok := info.Uses[id].(*types.Builtin); ok {
				if b.Name() == "copy" || b.Name() == "delete" || b.Name() == "clear" || b.Name() == "append" {
					checkWriteExpr(n.Args[0])
				}
				if guard && !constructor && b.Name() == "new" && guardType != nil {
					if t := info.TypeOf(n.Args[0]); t != nil && types.Unalias(t) == guardType {
						k.report(n, rel, "a %s is built outside the constructor %s", k.c.GuardType, k.c.Constructor)
					}
				}
			}
		}
		if fn, ok := calledFunc(n.Fun, info); ok && len(n.Args) > 0 && isMutatingStdlibFunc(fn) {
			checkWriteExpr(n.Args[0])
		}
	case *ast.CompositeLit:
		if guard && !constructor && guardType != nil {
			if t := info.TypeOf(n); t != nil && derefType(t) == guardType {
				k.report(n, rel, "a %s is built outside the constructor %s", k.c.GuardType, k.c.Constructor)
			}
		}
	case *ast.ValueSpec:
		if guard && n.Type != nil && guardType != nil {
			if t := info.TypeOf(n.Type); t != nil && types.Unalias(t) == guardType {
				k.report(n, rel, "a %s value is declared outside the constructor", k.c.GuardType)
			}
		}
	}
}

func (k *checker) typeConstructor(fn *ast.FuncDecl, rel string, info *types.Info, guardType types.Type, overrideVars map[*types.Var]string) int {
	if fn.Body == nil {
		return 0
	}
	var runObj *types.Var
	if fn.Type.Params != nil {
		for _, f := range fn.Type.Params.List {
			for _, n := range f.Names {
				if n.Name == k.c.RunParameter {
					if v, ok := info.Defs[n].(*types.Var); ok {
						runObj = v
					}
				}
			}
		}
	}
	if runObj == nil {
		k.report(fn, rel, "the constructor does not receive the authorised run as %q", k.c.RunParameter)
	}

	literals := 0
	var resolverObj *types.Var
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if name.Name == k.c.RunParameter {
					k.report(n, rel, "the constructor replaces the authorised run")
				}
				if name.Name == k.c.ResolverVar {
					if v, ok := info.Defs[name].(*types.Var); ok {
						resolverObj = v
					}
					if i >= len(n.Values) {
						k.report(n, rel, "the resolver is not initialized from the validated configuration path")
					} else if got := types.ExprString(n.Values[i]); !slices.Contains(k.c.ResolverSources, got) {
						k.report(n, rel, "the resolver is taken from %s, not from the validated configuration path", got)
					}
				}
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				if id, ok := ast.Unparen(l).(*ast.Ident); ok {
					if id.Name == k.c.RunParameter || (runObj != nil && info.Uses[id] == runObj) {
						k.report(n, rel, "the constructor replaces the authorised run")
					}
					if id.Name == k.c.ResolverVar {
						if n.Tok == token.DEFINE {
							if v, ok := info.Defs[id].(*types.Var); ok {
								resolverObj = v
							}
						}
						rhs := n.Rhs[min(i, len(n.Rhs)-1)]
						if got := types.ExprString(rhs); !slices.Contains(k.c.ResolverSources, got) {
							k.report(n, rel, "the resolver is taken from %s, not from the validated configuration path", got)
						}
					}
				} else if runObj != nil {
					if _, _, ok := varWritten(l, info, map[*types.Var]string{runObj: k.c.RunParameter}); ok {
						k.report(n, rel, "the constructor replaces the authorised run")
					}
				}
			}
		case *ast.RangeStmt:
			checkRange := func(e ast.Expr) {
				if e == nil {
					return
				}
				if id, ok := ast.Unparen(e).(*ast.Ident); ok {
					if id.Name == k.c.RunParameter || (runObj != nil && info.Uses[id] == runObj) {
						k.report(n, rel, "the constructor replaces the authorised run")
					}
					if id.Name == k.c.ResolverVar {
						k.report(n, rel, "the resolver is taken from range, not from the validated configuration path")
					}
				} else if runObj != nil {
					if _, _, ok := varWritten(e, info, map[*types.Var]string{runObj: k.c.RunParameter}); ok {
						k.report(n, rel, "the constructor replaces the authorised run")
					}
				}
			}
			checkRange(n.Key)
			checkRange(n.Value)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				if runObj != nil {
					if _, _, ok := varWritten(n.X, info, map[*types.Var]string{runObj: k.c.RunParameter}); ok {
						k.report(n, rel, "the constructor replaces the authorised run")
					}
				}
				if id, ok := unwrapWritable(n.X).(*ast.Ident); ok && id.Name == k.c.ResolverVar {
					k.report(n, rel, "the resolver may not have its address taken")
				}
			}
		case *ast.CompositeLit:
			if guardType == nil {
				return true
			}
			if t := info.TypeOf(n); t == nil || derefType(t) != guardType {
				return true
			}
			literals++
			set := map[string]ast.Expr{}
			for _, e := range n.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					k.report(n, rel, "the %s literal must be keyed", k.c.GuardType)
					return true
				}
				set[types.ExprString(kv.Key)] = kv.Value
			}
			for _, field := range k.c.OverrideFields {
				val, present := set[field]
				got := ""
				if present {
					got = types.ExprString(val)
				}
				want, approved := k.c.Approved[field]
				switch {
				case approved && got != want:
					k.report(n, rel, "the constructor must set %s to %s, found %q", field, want, got)
				case !approved && present:
					k.report(n, rel, "the constructor must not set %s", field)
				case approved && field == "permit" && runObj != nil:
					if sel, ok := ast.Unparen(val).(*ast.SelectorExpr); ok {
						if id, ok := sel.X.(*ast.Ident); ok && info.Uses[id] != runObj {
							k.report(n, rel, "the constructor must use the authorised run parameter for %s", field)
						}
					}
				case approved && field == "resolver" && resolverObj != nil:
					if id, ok := ast.Unparen(val).(*ast.Ident); ok && info.Uses[id] != resolverObj {
						k.report(n, rel, "the constructor must use the validated local %s", k.c.ResolverVar)
					}
				}
			}
		}
		return true
	})
	return literals
}

func (k *checker) typeCheckPlacement(root string, l *variantLoader) {
	c := k.c.capability
	var checkType types.Type
	var checkIface *types.Interface
	var supType types.Type
	var supChecksVar *types.Var
	var supChecksIdx = -1

	if engLP := l.loaded[c.ContractDir]; engLP != nil && engLP.pkg != nil {
		if obj := engLP.pkg.Scope().Lookup("Check"); obj != nil {
			checkType = types.Unalias(obj.Type())
			if iface, ok := checkType.Underlying().(*types.Interface); ok && iface.NumMethods() > 0 {
				checkIface = iface
			}
		}
		if obj := engLP.pkg.Scope().Lookup("Supervisor"); obj != nil {
			supType = types.Unalias(obj.Type())
			if st, ok := supType.Underlying().(*types.Struct); ok {
				for i := range st.NumFields() {
					f := st.Field(i)
					if f.Name() == "Checks" {
						supChecksVar = f
						supChecksIdx = i
						break
					}
				}
			}
		}
	}

	for dirRel, lp := range l.loaded {
		inside := dirRel == c.CheckDir || strings.HasPrefix(dirRel, c.CheckDir+"/")
		isEngine := dirRel == c.ContractDir

		for _, af := range lp.files {
			rel := fileRel(root, l.fset, af)
			fixture := slices.Contains(k.c.ApprovedFixtures, rel)

			// 1. Embedding engine.Check (even via type aliases) anywhere in production.
			if checkType != nil && !fixture {
				checkEmbed := func(fields *ast.FieldList) {
					if fields == nil {
						return
					}
					for _, field := range fields.List {
						if len(field.Names) != 0 {
							continue
						}
						if t := lp.info.TypeOf(field.Type); t != nil && types.Unalias(t) == checkType {
							k.out = append(k.out, rel+": embeds the check contract")
						}
					}
				}
				ast.Inspect(af, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.StructType:
						checkEmbed(n.Fields)
					case *ast.InterfaceType:
						checkEmbed(n.Methods)
					}
					return true
				})
			}

			// 2. suppliesChecks: Supervisor literals (including aliases & elided literals) and writes to Supervisor.Checks.
			if supType != nil && !isEngine && !fixture {
				k.typeCheckSuppliesChecks(af, rel, lp.info, supType, supChecksVar, supChecksIdx)
			}

			// 3. Method-set / contract implementation outside CheckDir (and fixtures).
			if inside || fixture {
				continue
			}
			checkConcreteType := func(name string, t types.Type) {
				if t == nil || types.IsInterface(t) {
					return
				}
				implements := checkIface != nil && (types.Implements(t, checkIface) || types.Implements(types.NewPointer(t), checkIface))
				mset := types.NewMethodSet(types.NewPointer(t))
				hasPair := mset.Lookup(nil, "Operations") != nil && mset.Lookup(nil, "Run") != nil
				if implements || hasPair {
					k.out = append(k.out, fmt.Sprintf("%s.%s: implements a check outside %s", dirRel, name, c.CheckDir))
				}
			}
			for id, obj := range lp.info.Defs {
				if obj == nil || id.Name == "_" {
					continue
				}
				if tn, ok := obj.(*types.TypeName); ok && !tn.IsAlias() && lp.pkg == tn.Pkg() {
					if l.fset.Position(id.Pos()).Filename == l.fset.Position(af.Pos()).Filename {
						checkConcreteType(tn.Name(), tn.Type())
					}
				}
			}
			ast.Inspect(af, func(n ast.Node) bool {
				if st, ok := n.(*ast.StructType); ok {
					if tv, ok := lp.info.Types[st]; ok {
						checkConcreteType("<anonymous>", tv.Type)
					}
				}
				return true
			})
		}
	}
}

func (k *checker) typeCheckSuppliesChecks(af *ast.File, rel string, info *types.Info, supType types.Type, supChecksVar *types.Var, supChecksIdx int) {
	targets := map[*types.Var]string{}
	if supChecksVar != nil {
		targets[supChecksVar] = "Checks"
	}
	checkWrite := func(e ast.Expr) {
		if e == nil || len(targets) == 0 {
			return
		}
		if _, _, ok := varWritten(e, info, targets); ok {
			k.out = append(k.out, rel+": assigns Checks: the Supervisor takes checks only through the validated registry")
		}
	}

	ast.Inspect(af, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			t := info.TypeOf(n)
			if t == nil || derefType(t) != supType {
				return true
			}
			for i, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Checks" {
						k.out = append(k.out, rel+": gives the Supervisor checks other than through the validated registry")
					}
				} else if supChecksIdx >= 0 && i == supChecksIdx {
					k.out = append(k.out, rel+": gives the Supervisor checks other than through the validated registry")
				}
			}
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				checkWrite(l)
			}
		case *ast.RangeStmt:
			if n.Tok == token.ASSIGN {
				checkWrite(n.Key)
				checkWrite(n.Value)
			}
		case *ast.IncDecStmt:
			checkWrite(n.X)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				checkWrite(n.X)
			}
		case *ast.CallExpr:
			if id, ok := ast.Unparen(n.Fun).(*ast.Ident); ok && len(n.Args) > 0 {
				if b, ok := info.Uses[id].(*types.Builtin); ok && (b.Name() == "copy" || b.Name() == "delete" || b.Name() == "clear" || b.Name() == "append") {
					checkWrite(n.Args[0])
				}
			}
			if fn, ok := calledFunc(n.Fun, info); ok && len(n.Args) > 0 && isMutatingStdlibFunc(fn) {
				checkWrite(n.Args[0])
			}
		}
		return true
	})
}

func (k *checker) typeCheckBoundary(l *variantLoader) {
	c := k.c.capability
	for dirRel, chain := range k.closure {
		lp := l.loaded[dirRel]
		if lp == nil {
			continue
		}
		chainStr := strings.Join(chain, " -> ")
		for _, af := range lp.files {
			ast.Inspect(af, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Ident:
					obj := lp.info.Uses[n]
					if obj == nil || obj.Pkg() == nil {
						return true
					}
					p := obj.Pkg().Path()
					if names := c.Denied[p]; slices.Contains(names, obj.Name()) {
						k.out = append(k.out, fmt.Sprintf("%s: uses %q.%s", chainStr, p, obj.Name()))
					}
					if rel, inModule := strings.CutPrefix(p, l.module+"/"); inModule {
						if names := c.Boundaries[rel]; names != nil && obj.Exported() && obj.Pkg().Scope().Lookup(obj.Name()) == obj && !slices.Contains(names, obj.Name()) {
							k.out = append(k.out, fmt.Sprintf("%s: uses %q.%s, which is not approved for checks", chainStr, p, obj.Name()))
						}
					}
				case *ast.SelectorExpr:
					if slices.Contains(c.DeniedMethods, n.Sel.Name) {
						k.out = append(k.out, fmt.Sprintf("%s: uses a method named %s", chainStr, n.Sel.Name))
					}
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						k.checkForeignWrite(chainStr, lhs, lp.info, lp.pkg)
					}
				case *ast.RangeStmt:
					if n.Tok == token.ASSIGN {
						k.checkForeignWrite(chainStr, n.Key, lp.info, lp.pkg)
						k.checkForeignWrite(chainStr, n.Value, lp.info, lp.pkg)
					}
				case *ast.IncDecStmt:
					k.checkForeignWrite(chainStr, n.X, lp.info, lp.pkg)
				case *ast.UnaryExpr:
					if n.Op == token.AND {
						k.checkForeignWrite(chainStr, n.X, lp.info, lp.pkg)
					}
				case *ast.CallExpr:
					if id, ok := ast.Unparen(n.Fun).(*ast.Ident); ok && len(n.Args) > 0 {
						if b, ok := lp.info.Uses[id].(*types.Builtin); ok && (b.Name() == "copy" || b.Name() == "delete" || b.Name() == "clear" || b.Name() == "append") {
							k.checkForeignWrite(chainStr, n.Args[0], lp.info, lp.pkg)
						}
					}
					if fn, ok := calledFunc(n.Fun, lp.info); ok && len(n.Args) > 0 && isMutatingStdlibFunc(fn) {
						k.checkForeignWrite(chainStr, n.Args[0], lp.info, lp.pkg)
					}
				case *ast.InterfaceType:
					if tv, ok := lp.info.Types[n]; ok {
						if iface, ok := tv.Type.(*types.Interface); ok {
							for i := range iface.NumMethods() {
								m := iface.Method(i)
								if slices.Contains(c.PrivilegedMethods, m.Name()) {
									k.out = append(k.out, fmt.Sprintf("%s: declares the privileged method %s", chainStr, m.Name()))
								}
							}
						}
					}
				}
				return true
			})
		}
	}
}

func (k *checker) checkForeignWrite(chainStr string, e ast.Expr, info *types.Info, curPkg *types.Package) {
	e = ast.Unparen(e)
	for e != nil {
		switch x := e.(type) {
		case *ast.Ident:
			if v, ok := info.Uses[x].(*types.Var); ok && v.Pkg() != nil && v.Pkg() != curPkg && !v.IsField() {
				k.out = append(k.out, fmt.Sprintf("%s: writes, or takes a writable reference to, %q.%s", chainStr, v.Pkg().Path(), v.Name()))
			}
			return
		case *ast.SelectorExpr:
			if _, isSel := info.Selections[x]; !isSel {
				if v, ok := info.Uses[x.Sel].(*types.Var); ok && v.Pkg() != nil && v.Pkg() != curPkg && !v.IsField() {
					k.out = append(k.out, fmt.Sprintf("%s: writes, or takes a writable reference to, %q.%s", chainStr, v.Pkg().Path(), v.Name()))
					return
				}
			}
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.TypeAssertExpr:
			e = x.X
		default:
			return
		}
	}
}

func calledFunc(fun ast.Expr, info *types.Info) (*types.Func, bool) {
	fun = ast.Unparen(fun)
	switch f := fun.(type) {
	case *ast.Ident:
		fn, ok := info.Uses[f].(*types.Func)
		return fn, ok
	case *ast.SelectorExpr:
		fn, ok := info.Uses[f.Sel].(*types.Func)
		return fn, ok
	case *ast.IndexExpr:
		return calledFunc(f.X, info)
	case *ast.IndexListExpr:
		return calledFunc(f.X, info)
	}
	return nil, false
}

var (
	slicesMutators = map[string]bool{
		"Sort": true, "SortFunc": true, "SortStableFunc": true, "Reverse": true,
		"Replace": true, "Delete": true, "DeleteFunc": true, "Compact": true,
		"CompactFunc": true, "Insert": true,
	}
	mapsMutators = map[string]bool{"Copy": true, "DeleteFunc": true}
	sortMutators = map[string]bool{
		"Sort": true, "Stable": true, "Reverse": true,
		"Ints": true, "Float64s": true, "Strings": true,
		"Slice": true, "SliceStable": true,
	}
)

func isMutatingStdlibFunc(fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	switch path.Clean(fn.Pkg().Path()) {
	case "slices":
		return slicesMutators[fn.Name()]
	case "maps":
		return mapsMutators[fn.Name()]
	case "sort":
		return sortMutators[fn.Name()]
	}
	return false
}
