package main

// The capability boundary of native check packages (M2-0 P7, ADR-0002,
// IG-M2P-R2-07; docs/design/CHECK-BOUNDARY.md). It is an allowlist: what is not named
// is refused. It is a development and release rule, not a sandbox.
//
// Every package under the check namespace, and every module package it reaches
// that is not a named boundary, may import only the packages listed here. Every
// non-test file is read whatever its build constraints, so no tag, target or
// cgo setting hides one.

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type capability struct {
	CheckDir string // the namespace of native check packages

	Pure []string // outside packages a check may import
	// Forbidden names of otherwise pure packages.
	Denied map[string][]string
	// Refused as a method of any value: what it does cannot be seen from names.
	DeniedMethods []string
	// Boundaries are module packages a check may import but whose insides are
	// not its closure: only the listed names may be used (nil: any).
	Boundaries map[string][]string
	// Pinned boundaries may use any of their names, so their imports are fixed.
	Pinned map[string][]string

	ContractDir       string   // the package a check implements
	ContractUsers     []string // who else may import it
	CheckLinkAllowed  []string // authorized wiring files allowed to import CheckDir
	CheckGuardMethods []string // guard methods a check may call
	PrivilegedMethods []string // methods no check interface may declare
}

func capabilities() capability {
	return capability{
		CheckDir: "internal/checks",
		Pure: []string{"bytes", "cmp", "context", "crypto/ecdsa", "crypto/ed25519", "crypto/elliptic", "crypto/rsa",
			"crypto/sha256", "crypto/x509", "crypto/x509/pkix", "encoding/asn1", "encoding/base64", "encoding/hex",
			"encoding/json", "errors", "fmt", "golang.org/x/net/idna", "maps", "math", "math/big", "net/mail",
			"net/netip", "net/url", "regexp", "slices", "sort", "strconv", "strings", "sync", "time", "unicode",
			"unicode/utf8"},
		Denied: map[string][]string{
			"crypto/x509": {"CertPool", "NewCertPool", "SystemCertPool", "SetFallbackRoots", "VerifyOptions"},
			"fmt":         {"Print", "Printf", "Println", "Scan", "Scanf", "Scanln"},
			"time":        {"LoadLocation"},
		},
		DeniedMethods: []string{"Verify"},
		Boundaries: map[string][]string{
			"internal/netguard": {"Handle", "Answer", "Record", "TLSInfo", "Response", "Probe", "Negotiation", "Verification",
				"Accepted", "RejectedByServer", "Inconclusive", "ClientCannotTest", "Verified", "Untrusted", "Expired",
				"HostnameMismatch", "VerificationError", "NotEvaluated", "ErrConnect", "ErrTLS", "ErrUntrusted", "ErrHTTP",
				"ErrTargetBudget", "ErrRefused", "ErrVersion", "ErrDNS", "ErrQueryBudget", "ErrBlocked", "ErrResolver",
				"Resolution", "Family"},
			"internal/engine":   {"Check", "Result"},
			"internal/findings": nil,
		},
		Pinned: map[string][]string{
			"internal/findings": {"bytes", "crypto/sha256", "encoding/binary", "encoding/hex", "encoding/json", "errors",
				"@internal/hostname", "@internal/output", "maps", "math", "net/netip", "reflect", "regexp", "slices",
				"strings", "time", "unicode/utf8"},
			"internal/hostname": {"errors", "net/netip", "strings", "golang.org/x/net/idna"},
			"internal/output":   {"fmt", "io", "regexp", "strings", "unicode", "unicode/utf8"},
		},
		ContractDir:       "internal/engine",
		ContractUsers:     []string{"internal/cli", "internal/engine"},
		CheckLinkAllowed:  []string{"internal/cli/wire.go"},
		CheckGuardMethods: []string{"Query", "Addresses", "Resolve", "Handshake", "HandshakeAt", "Get"},
		PrivilegedMethods: []string{"OpenAWS", "OpenCluster", "InspectPublished", "AddEvidence", "AddInput", "Close", "Ended", "Issue", "Population", "ProviderGet", "Publish", "RecordExceptions", "RecordSubprocess", "Release", "Resolver", "StartActiveEgress",
			"StartProviderEgress", "VerifyControl"},
	}
}

// native are sources the Go files do not show.
var native = []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".m", ".mm", ".s", ".S", ".sx", ".f", ".F",
	".for", ".f90", ".swig", ".swigcxx", ".syso"}

type boundary struct {
	k      *checker
	root   string
	module string
	chain  map[string][]string // package directory to how a check reached it
	queue  []string
	used   map[string]bool // boundaries a closure imports
}

func modulePath(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
			return f[1], nil
		}
	}
	return "", errors.New("go.mod names no module")
}

// sources parses the non-test Go files of a package directory. A link, a nested
// module or an empty package leaves the inventory incomplete.
func (b *boundary) sources(dir string) (files []*ast.File, names, others []string, err error) {
	if path.Clean(dir) != dir || strings.HasPrefix(dir, "..") {
		return nil, nil, nil, fmt.Errorf("%s: not a package of this module", dir)
	}
	if err := b.ancestry(dir); err != nil {
		return nil, nil, nil, err
	}
	entries, err := os.ReadDir(filepath.Join(b.root, dir))
	if err != nil {
		return nil, nil, nil, err
	}
	for _, e := range entries {
		n, rel := e.Name(), path.Join(dir, e.Name())
		switch {
		case strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_"):
		case e.Type()&fs.ModeSymlink != 0:
			return nil, nil, nil, fmt.Errorf("%s: a symbolic link cannot be inventoried", rel)
		case e.IsDir():
		case n == "go.mod":
			return nil, nil, nil, fmt.Errorf("%s: a nested module cannot be inventoried", rel)
		case slices.Contains(native, path.Ext(n)):
			others = append(others, rel)
		case strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go"):
			f, err := parser.ParseFile(b.k.fset, filepath.Join(b.root, rel), nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return nil, nil, nil, err
			}
			files, names = append(files, f), append(names, rel)
		}
	}
	return files, names, others, nil
}

// ancestry requires every directory down to dir to be a directory itself, not a
// link to one (IG-M2-P7-M02), and not a nested Go module.
func (b *boundary) ancestry(dir string) error {
	at := b.root
	for _, part := range strings.Split(dir, "/") {
		at = filepath.Join(at, part)
		st, err := os.Lstat(at)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("%s: %s is not a plain directory", dir, part)
		}
		if _, err := os.Lstat(filepath.Join(at, "go.mod")); err == nil {
			return fmt.Errorf("%s: a nested module cannot be inventoried", path.Join(relSlash(b.root, at), "go.mod"))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (b *boundary) report(dir, format string, args ...any) {
	b.k.out = append(b.k.out, strings.Join(b.chain[dir], " -> ")+": "+fmt.Sprintf(format, args...))
}

func (b *boundary) reach(from, dir string) {
	if _, seen := b.chain[dir]; !seen {
		b.chain[dir] = append(slices.Clone(b.chain[from]), dir)
		b.queue = append(b.queue, dir)
	}
}

// checkPackages enforces the capability boundary of native check packages.
func (k *checker) checkPackages(root string) error {
	c := k.c.capability
	b := &boundary{k: k, root: root, chain: map[string][]string{}, used: map[string]bool{}}
	var err error
	if b.module, err = modulePath(root); err != nil {
		return err
	}
	if err := b.pinned(); err != nil {
		return err
	}
	if err := b.contract(); err != nil {
		return err
	}
	if err := b.placement(); err != nil {
		return err
	}
	// Every directory of the namespace that holds source is a check package,
	// testdata included: it can be imported by name.
	start := filepath.Join(root, c.CheckDir)
	if _, err := os.Lstat(start); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	err = filepath.WalkDir(start, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: a symbolic link cannot be inventoried", relSlash(root, p))
		}
		if !d.IsDir() {
			if d.Name() == "go.mod" {
				return fmt.Errorf("%s: a nested module cannot be inventoried", relSlash(root, p))
			}
			dir := relSlash(root, filepath.Dir(p))
			if n := d.Name(); strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") || slices.Contains(native, filepath.Ext(n)) {
				if _, seen := b.chain[dir]; !seen {
					b.chain[dir] = []string{dir}
					b.queue = append(b.queue, dir)
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	k.checkCount = len(b.queue)
	for len(b.queue) > 0 {
		dir := b.queue[0]
		b.queue = b.queue[1:]
		if err := b.inspect(dir); err != nil {
			return err
		}
	}
	for dir := range b.used {
		files, _, _, err := b.sources(dir)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("%s: a boundary in use holds no source", dir)
		}
	}
	k.closure = b.chain
	return nil
}

func (b *boundary) inspect(dir string) error {
	files, _, others, err := b.sources(dir)
	if err != nil {
		return err
	}
	for _, o := range others {
		b.report(dir, "%s is native source or an object file", o)
	}
	if len(files) == 0 && len(others) == 0 {
		return fmt.Errorf("%s: no source to examine", dir)
	}
	for _, f := range files {
		b.file(dir, f)
	}
	return nil
}

func (b *boundary) file(dir string, f *ast.File) {
	c := b.k.c.capability
	local := map[string]string{} // name in this file to import path
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := path.Base(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		if name == "." {
			b.report(dir, "dot import of %q", p)
		}
		local[name] = p
		rel, inModule := strings.CutPrefix(p, b.module+"/")
		switch {
		case inModule:
			if _, ok := c.Boundaries[rel]; !ok {
				b.reach(dir, rel)
			} else {
				b.used[rel] = true
			}
		case !slices.Contains(c.Pure, p):
			b.k.out = append(b.k.out, fmt.Sprintf("%s -> %q: not an import a check may have", strings.Join(b.chain[dir], " -> "), p))
		}
	}
	for _, group := range f.Comments {
		for _, line := range group.List {
			if strings.HasPrefix(line.Text, "//go:linkname") || strings.HasPrefix(line.Text, "//go:cgo_") || strings.HasPrefix(line.Text, "//export ") || strings.HasPrefix(line.Text, "//export\t") {
				b.report(dir, "linker or cgo directive %q", strings.Fields(line.Text)[0])
			}
		}
	}
	// the package a selector names, if its operand is an import of this file
	selected := func(e ast.Expr) (string, string, bool) {
		s, ok := ast.Unparen(e).(*ast.SelectorExpr)
		if !ok {
			return "", "", false
		}
		id, ok := s.X.(*ast.Ident)
		if !ok || local[id.Name] == "" {
			return "", "", false
		}
		return local[id.Name], s.Sel.Name, true
	}
	// written reports a write to, or a way to write to, a variable of another
	// package, however deep into it the expression reaches (IG-M2-P7-H01).
	written := func(e ast.Expr) {
		for e != nil {
			if p, n, ok := selected(e); ok {
				b.report(dir, "writes, or takes a writable reference to, %q.%s", p, n)
				return
			}
			switch x := e.(type) {
			case *ast.ParenExpr:
				e = x.X
			case *ast.StarExpr:
				e = x.X
			case *ast.SelectorExpr:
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
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			// Whatever the operand looks like: a local name can shadow an
			// import (IG-M2-P7-M01).
			if slices.Contains(c.DeniedMethods, n.Sel.Name) {
				b.report(dir, "uses a method named %s", n.Sel.Name)
			}
			p, name, ok := selected(n)
			if !ok {
				return true
			}
			if slices.Contains(c.Denied[p], name) {
				b.report(dir, "uses %q.%s", p, name)
			}
			if rel, inModule := strings.CutPrefix(p, b.module+"/"); inModule {
				if names := c.Boundaries[rel]; names != nil && !slices.Contains(names, name) {
					b.report(dir, "uses %q.%s, which is not approved for checks", p, name)
				}
			}
		case *ast.AssignStmt: // plain and compound
			for _, l := range n.Lhs {
				written(l)
			}
		case *ast.RangeStmt:
			if n.Tok == token.ASSIGN {
				written(n.Key)
				written(n.Value)
			}
		case *ast.IncDecStmt:
			written(n.X)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				written(n.X)
			}
		case *ast.CallExpr:
			if id, ok := ast.Unparen(n.Fun).(*ast.Ident); ok && len(n.Args) > 0 && (id.Name == "copy" || id.Name == "delete" || id.Name == "clear" || id.Name == "append") {
				written(n.Args[0])
			} else if p, name, ok := selected(n.Fun); ok && len(n.Args) > 0 {
				if (p == "slices" && slicesMutators[name]) || (p == "maps" && mapsMutators[name]) || (p == "sort" && sortMutators[name]) {
					written(n.Args[0])
				}
			}
		case *ast.InterfaceType:
			for _, m := range n.Methods.List {
				for _, name := range m.Names {
					if slices.Contains(c.PrivilegedMethods, name.Name) {
						b.report(dir, "declares the privileged method %s", name.Name)
					}
				}
			}
		}
		return true
	})
}

// pinned holds the imports of the boundaries whose every name a check may use.
func (b *boundary) pinned() error {
	for dir, allowed := range b.k.c.capability.Pinned {
		if _, err := os.Lstat(filepath.Join(b.root, dir)); errors.Is(err, os.ErrNotExist) {
			continue // a use of it is checked where it is imported
		}
		files, _, others, err := b.sources(dir)
		if err != nil {
			return err
		}
		for _, o := range others {
			b.k.out = append(b.k.out, o+": native source in a pinned package")
		}
		for _, f := range files {
			for _, im := range f.Imports {
				p, _ := strconv.Unquote(im.Path.Value)
				name := p
				if rel, ok := strings.CutPrefix(p, b.module+"/"); ok {
					name = "@" + rel
				}
				if !slices.Contains(allowed, name) {
					b.k.out = append(b.k.out, fmt.Sprintf("%s: imports %q, which its pinned list does not have", dir, p))
				}
			}
		}
	}
	return nil
}

// contract finds checks written outside the namespace: only these packages may
// import what a check implements.
func (b *boundary) contract() error {
	c := b.k.c.capability
	_, files, err := goSources(b.root)
	if err != nil {
		return err
	}
	for _, file := range files {
		rel := relSlash(b.root, file)
		dir := path.Dir(rel)
		if dir == c.CheckDir || strings.HasPrefix(dir, c.CheckDir+"/") || slices.Contains(c.ContractUsers, dir) {
			continue
		}
		f, err := parser.ParseFile(b.k.fset, file, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); p == b.module+"/"+c.ContractDir {
				b.k.out = append(b.k.out, fmt.Sprintf("%s: imports %q outside %s: checks belong in that namespace", rel, p, c.CheckDir))
			}
		}
	}
	return nil
}

// checkPackageCount is what the check namespace holds, for the report.
func checkPackageCount(root string, c config) (int, error) {
	k := &checker{c: c, fset: token.NewFileSet()}
	err := k.checkPackages(root)
	return k.checkCount, err
}
