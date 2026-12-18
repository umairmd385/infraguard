package main

// Where checks may be (M2-0 P8): implemented only in the check namespace, and
// linked by nothing outside it. Wiring checks into a build needs the owner's
// authorisation, and changing this rule is part of doing it.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path"
	"slices"
	"strconv"
	"strings"
)

func (b *boundary) placement() error {
	c := b.k.c.capability
	namespace, contract := b.module+"/"+c.CheckDir, b.module+"/"+c.ContractDir
	_, files, err := goSources(b.root)
	if err != nil {
		return err
	}
	methods := map[string]int{} // directory and receiver type to which of the two it has
	for _, file := range files {
		rel := relSlash(b.root, file)
		dir := path.Dir(rel)
		inside := dir == c.CheckDir || strings.HasPrefix(dir, c.CheckDir+"/")
		f, err := parser.ParseFile(b.k.fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		contractNames := map[string]bool{}
		dotEngine := false
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if !inside && !slices.Contains(c.CheckLinkAllowed, rel) && (p == namespace || strings.HasPrefix(p, namespace+"/")) {
				b.k.out = append(b.k.out, fmt.Sprintf("%s: links the check package %q outside authorized wiring", rel, p))
			}
			if p == contract {
				name := path.Base(p)
				if im.Name != nil {
					name = im.Name.Name
				}
				switch name {
				case ".":
					dotEngine = true
				case "_":
				default:
					contractNames[name] = true
				}
			}
		}
		// An embedded contract would let any implementation pass as a check of
		// the package that embeds it.
		embeds := func(fields *ast.FieldList) {
			for _, field := range fields.List {
				if len(field.Names) != 0 {
					continue
				}
				ft := ast.Unparen(field.Type)
				if s, ok := ft.(*ast.SelectorExpr); ok && s.Sel.Name == "Check" {
					if id, ok := ast.Unparen(s.X).(*ast.Ident); ok && contractNames[id.Name] {
						b.k.out = append(b.k.out, rel+": embeds the check contract")
					}
				} else if id, ok := ft.(*ast.Ident); ok && dotEngine && id.Name == "Check" {
					b.k.out = append(b.k.out, rel+": embeds the check contract")
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.StructType:
				embeds(n.Fields)
			case *ast.InterfaceType:
				embeds(n.Methods)
			}
			return true
		})
		fixture := slices.Contains(b.k.c.ApprovedFixtures, rel)
		if (len(contractNames) > 0 || dotEngine) && dir != c.ContractDir && !fixture {
			b.suppliesChecks(f, rel, contractNames, dotEngine)
		}
		if inside || fixture {
			continue
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 {
				continue
			}
			t := fn.Recv.List[0].Type
			for {
				switch x := t.(type) {
				case *ast.StarExpr:
					t = x.X
					continue
				case *ast.ParenExpr:
					t = x.X
					continue
				case *ast.IndexExpr:
					t = x.X
					continue
				case *ast.IndexListExpr:
					t = x.X
					continue
				}
				break
			}
			if id, ok := t.(*ast.Ident); ok {
				switch fn.Name.Name {
				case "Operations":
					methods[dir+"."+id.Name] |= 1
				case "Run":
					methods[dir+"."+id.Name] |= 2
				}
			}
		}
	}
	for name, has := range methods {
		if has == 3 {
			b.k.out = append(b.k.out, fmt.Sprintf("%s: implements a check outside %s", name, c.CheckDir))
		}
	}
	return nil
}

// suppliesChecks refuses production code that gives the supervisor its checks
// other than through the validated registry (IG-M2-F0-M02): a Supervisor literal
// with a Checks key, or any assignment to a field called Checks. Fixtures set it
// from their own approved file; reads are free.
func (b *boundary) suppliesChecks(f *ast.File, rel string, contractNames map[string]bool, dotEngine bool) {
	isSupervisorType := func(t ast.Expr) bool {
		t = ast.Unparen(t)
		if s, ok := t.(*ast.SelectorExpr); ok && s.Sel.Name == "Supervisor" {
			if id, ok := ast.Unparen(s.X).(*ast.Ident); ok && contractNames[id.Name] {
				return true
			}
		}
		if id, ok := t.(*ast.Ident); ok && dotEngine && id.Name == "Supervisor" {
			return true
		}
		return false
	}
	checkChecksWrite := func(e ast.Expr) {
		for cur := ast.Unparen(e); cur != nil; {
			switch x := cur.(type) {
			case *ast.SelectorExpr:
				if x.Sel.Name == "Checks" {
					b.k.pendingChecksWrites = append(b.k.pendingChecksWrites, pendingViolation{
						rel: rel,
						msg: rel + ": assigns Checks: the Supervisor takes checks only through the validated registry",
					})
					return
				}
				cur = x.X
			case *ast.ParenExpr:
				cur = x.X
			case *ast.StarExpr:
				cur = x.X
			case *ast.IndexExpr:
				cur = x.X
			case *ast.SliceExpr:
				cur = x.X
			case *ast.TypeAssertExpr:
				cur = x.X
			default:
				return
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			if isSupervisorType(n.Type) {
				for _, e := range n.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if types.ExprString(kv.Key) == "Checks" {
							b.k.out = append(b.k.out, rel+": gives the Supervisor checks other than through the validated registry")
						}
					} else {
						b.k.out = append(b.k.out, rel+": gives the Supervisor checks other than through the validated registry")
					}
				}
			}
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				checkChecksWrite(l)
			}
		case *ast.RangeStmt:
			if n.Tok == token.ASSIGN {
				checkChecksWrite(n.Key)
				checkChecksWrite(n.Value)
			}
		case *ast.IncDecStmt:
			checkChecksWrite(n.X)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				checkChecksWrite(n.X)
			}
		case *ast.CallExpr:
			if id, ok := ast.Unparen(n.Fun).(*ast.Ident); ok && len(n.Args) > 0 && (id.Name == "copy" || id.Name == "delete" || id.Name == "clear" || id.Name == "append") {
				checkChecksWrite(n.Args[0])
			}
		}
		return true
	})
}
