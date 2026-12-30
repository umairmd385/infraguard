package netguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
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
		// The one exception to the socket rule must stay a local pair.
		if filepath.ToSlash(path) == "../../internal/sandbox/worker_linux.go" {
			src, err := os.ReadFile(path)
			if err != nil || strings.Count(string(src), "unix.Socketpair(") != 1 ||
				!strings.Contains(string(src), "unix.Socketpair(unix.AF_UNIX,") {
				t.Errorf("%s: the worker channel must be one AF_UNIX pair", path)
			}
		}
		for _, imp := range file.Imports {
			name, _ := strconv.Unquote(imp.Path.Value)
			dir := filepath.ToSlash(filepath.Dir(path))
			// collect runs tools for `scan` (ADR-0015).
			if slices.Contains(refused, name) && !(name == "os/exec" && dir == "../../internal/collect") {
				t.Errorf("%s imports %s", path, name)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			// A binding holds a credential. Only the guard may ask for it.
			if s, ok := n.(*ast.SelectorExpr); ok && slices.Contains([]string{"KubernetesBinding", "AWSBinding", "EncryptionKey"}, s.Sel.Name) &&
				!strings.HasPrefix(filepath.ToSlash(path), "../../internal/authz/") {
				t.Errorf("%s reads a connection binding", path)
			}
			if s, ok := n.(*ast.SelectorExpr); ok {
				if pkg, ok := s.X.(*ast.Ident); ok && (pkg.Name == "unix" || pkg.Name == "syscall") && slices.Contains(calls, s.Sel.Name) &&
					// The pair joining the broker to its isolated worker (ADR-0018).
					// It is AF_UNIX and unnamed, so it reaches no network.
					!(s.Sel.Name == "Socketpair" && filepath.ToSlash(path) == "../../internal/sandbox/worker_linux.go") {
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
