package offline

import (
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// staticContext resolves a bounded set of same-file literal defaults and
// locals. Defaults are advisory because callers can override them.
func (a *assessor) staticContext(file *hcl.File) *hcl.EvalContext {
	ctx := &hcl.EvalContext{Variables: map[string]cty.Value{}}
	content, _, diags := file.Body.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
		{Type: "variable", LabelNames: []string{"name"}}, {Type: "locals"},
	}})
	if diags.HasErrors() {
		a.Incomplete = true
		return ctx
	}
	if len(content.Blocks) > 1024 {
		a.Incomplete = true
		return ctx
	}
	vars := map[string]cty.Value{}
	locals := map[string]hcl.Expression{}
	for _, block := range content.Blocks {
		if block.Type == "variable" {
			body, _, d := block.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "default"}}})
			if d.HasErrors() {
				a.Incomplete = true
				continue
			}
			if attr := body.Attributes["default"]; attr != nil {
				if v, ok := staticValue(attr.Expr, ctx, 0); ok {
					vars[block.Labels[0]] = v
					// A default does not establish the deployed input.
					a.Incomplete = true
				} else {
					a.Incomplete = true
				}
			}
		} else {
			attrs, d := block.Body.JustAttributes()
			if d.HasErrors() || len(locals)+len(attrs) > 1024 {
				a.Incomplete = true
				continue
			}
			for name, attr := range attrs {
				locals[name] = attr.Expr
			}
		}
	}
	ctx.Variables["var"] = cty.ObjectVal(vars)
	resolved := map[string]cty.Value{}
	for pass := 0; pass < 16 && len(resolved) < len(locals); pass++ {
		ctx.Variables["local"] = cty.ObjectVal(resolved)
		for name, expr := range locals {
			if _, ok := resolved[name]; ok {
				continue
			}
			if value, ok := staticValue(expr, ctx, 0); ok {
				resolved[name] = value
			}
		}
	}
	ctx.Variables["local"] = cty.ObjectVal(resolved)
	if len(resolved) != len(locals) {
		a.Incomplete = true
	}
	return ctx
}

// staticValue never evaluates functions, comprehensions, splats or providers.
// Its recursion and collection sizes are bounded.
func staticValue(expr hcl.Expression, ctx *hcl.EvalContext, depth int) (cty.Value, bool) {
	if expr == nil || depth > 16 {
		return cty.NilVal, false
	}
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return e.Val, e.Val.IsKnown() && !e.Val.IsNull()
	case *hclsyntax.TemplateExpr:
		if !e.IsStringLiteral() {
			return cty.NilVal, false
		}
		v, d := e.Value(nil)
		return v, !d.HasErrors() && v.IsKnown() && !v.IsNull()
	case *hclsyntax.ScopeTraversalExpr:
		v, d := e.Traversal.TraverseAbs(ctx)
		return v, !d.HasErrors() && v.IsWhollyKnown() && !v.IsNull()
	case *hclsyntax.ParenthesesExpr:
		return staticValue(e.Expression, ctx, depth+1)
	case *hclsyntax.TupleConsExpr:
		if len(e.Exprs) > 256 {
			return cty.NilVal, false
		}
		vals := make([]cty.Value, 0, len(e.Exprs))
		for _, item := range e.Exprs {
			v, ok := staticValue(item, ctx, depth+1)
			if !ok {
				return cty.NilVal, false
			}
			vals = append(vals, v)
		}
		return cty.TupleVal(vals), true
	case *hclsyntax.ConditionalExpr:
		cond, ok := staticValue(e.Condition, ctx, depth+1)
		if !ok || cond.Type() != cty.Bool {
			return cty.NilVal, false
		}
		yes, ok1 := staticValue(e.TrueResult, ctx, depth+1)
		no, ok2 := staticValue(e.FalseResult, ctx, depth+1)
		if !ok1 || !ok2 || !yes.Type().Equals(no.Type()) {
			return cty.NilVal, false
		}
		if cond.True() {
			return yes, true
		}
		return no, true
	default:
		return cty.NilVal, false
	}
}
