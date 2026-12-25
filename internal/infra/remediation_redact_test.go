package infra

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/output"
)

// Every string written into this package, the remediations among them, reads
// the same after redaction, so that no advice reaches the user as a mask.
func TestBuiltInRemediationsSurviveRedaction(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	remediations := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && key.Name == "General" {
					remediations++
				}
			case *ast.BasicLit:
				if n.Kind != token.STRING {
					break
				}
				s, err := strconv.Unquote(n.Value)
				if err == nil && output.Redact(s) != s {
					t.Errorf("%s: redaction changes %q to %q", path, s, output.Redact(s))
				}
			}
			return true
		})
	}
	if remediations == 0 {
		t.Fatal("no remediation was found")
	}
}
