package netguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ADR-0002: only netguard reaches the network. A development safeguard, not a
// sandbox; dependencies are reviewed separately. ADR-0015: internal/collect may
// also import os/exec, to run the built-in collectors for `scan`.
func TestOnlyNetguardImportsNetworking(t *testing.T) {
	refused := []string{"net", "net/http", "crypto/tls", "os/exec", "github.com/miekg/dns"}
	calls := []string{"Socket", "Socketpair", "Connect", "Bind", "Sendto", "Sendmsg"}
	checked := 0
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && (d.Name() == "netguard" || d.Name() == "evidence" || strings.HasPrefix(d.Name(), ".") && d.Name() != ".."):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		checked++
		for _, imp := range file.Imports {
			if name, _ := strconv.Unquote(imp.Path.Value); slices.Contains(refused, name) && !(name == "os/exec" && filepath.ToSlash(filepath.Dir(path)) == "../../internal/collect") {
				t.Errorf("%s imports %s", path, name)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if pkg, ok := s.X.(*ast.Ident); ok && (pkg.Name == "unix" || pkg.Name == "syscall") && slices.Contains(calls, s.Sel.Name) {
					t.Errorf("%s calls %s.%s", path, pkg.Name, s.Sel.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil || checked < 20 {
		t.Fatalf("setup: %v, %d files", err, checked)
	}
}
