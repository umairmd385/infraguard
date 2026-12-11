package main

// Where checks may be (M2-0 P8): implemented only in the check namespace, and
// linked by nothing outside it. Wiring checks into a build needs the owner's
// authorisation, and changing this rule is part of doing it.

import (
	"fmt"
	"go/ast"
	"go/parser"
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
		contractName := ""
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if !inside && (p == namespace || strings.HasPrefix(p, namespace+"/")) {
				b.k.out = append(b.k.out, fmt.Sprintf("%s: links the check package %q; no build may yet", rel, p))
			}
			if p == contract {
				contractName = path.Base(p)
				if im.Name != nil {
					contractName = im.Name.Name
				}
			}
		}
		// An embedded contract would let any implementation pass as a check of
		// the package that embeds it.
		embeds := func(fields *ast.FieldList) {
			for _, field := range fields.List {
				s, ok := field.Type.(*ast.SelectorExpr)
				if len(field.Names) != 0 || !ok || s.Sel.Name != "Check" {
					continue
				}
				if id, ok := s.X.(*ast.Ident); ok && contractName != "" && id.Name == contractName {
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
		if inside || slices.Contains(b.k.c.ApprovedFixtures, rel) {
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
