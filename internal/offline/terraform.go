package offline

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/umairmd385/infraguard/internal/strictjson"
	"github.com/zclconf/go-cty/cty"
)

// terraform evaluates a bounded subset of declarations and same-file values.
// It never loads providers, modules, external variables or state.
func (a *assessor) terraform(path string, raw []byte) {
	// Bound nesting before handing input to the recursive parser. Counting
	// delimiters in strings as well deliberately rejects some valid inputs.
	depth, openings := 0, 0
	for _, b := range raw {
		switch b {
		case '{', '[', '(':
			depth++
			openings++
			if depth > 48 || openings > 4096 {
				a.Incomplete = true
				return
			}
		case '}', ']', ')':
			if depth > 0 {
				depth--
			}
		}
	}
	if len(raw) > 256<<10 || strings.Count(string(raw), "\n") > 16000 {
		a.Incomplete = true
		return
	}
	parser := hclparse.NewParser()
	var file *hcl.File
	var diags hcl.Diagnostics
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if !strictjson.Valid(raw) {
			a.Incomplete = true
			return
		}
		file, diags = parser.ParseJSON(raw, path)
	} else {
		file, diags = parser.ParseHCL(raw, path)
	}
	if diags.HasErrors() || file == nil {
		a.Incomplete = true
		return
	}
	content, _, diags := file.Body.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
		{Type: "resource", LabelNames: []string{"type", "name"}},
		{Type: "module", LabelNames: []string{"name"}},
	}})
	if diags.HasErrors() {
		a.Incomplete = true
		return
	}
	if len(content.Blocks) > 4096 {
		a.Incomplete = true
		return
	}
	var static *hcl.EvalContext
	if !strings.HasSuffix(strings.ToLower(path), ".json") {
		static = a.staticContext(file)
	}
	for _, block := range content.Blocks {
		if block.Type == "module" {
			// Module resolution is never implicit. The selected directory
			// may contain local module files, but their inputs are unknown.
			a.Incomplete = true
			continue
		}
		typ := block.Labels[0]
		attrs := []string{}
		switch typ {
		case "aws_s3_bucket":
			attrs = []string{"acl"}
		case "aws_s3_bucket_public_access_block":
			attrs = []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"}
		case "aws_db_instance", "aws_rds_cluster":
			attrs = []string{"publicly_accessible", "storage_encrypted"}
		case "aws_vpc_security_group_ingress_rule":
			attrs = []string{"cidr_ipv4", "cidr_ipv6"}
		case "aws_security_group_rule":
			attrs = []string{"type", "cidr_blocks", "ipv6_cidr_blocks"}
		case "aws_security_group": // nested ingress below
		case "aws_instance": // nested metadata_options below
		default:
			continue
		}
		attrs = append(attrs, "count", "for_each")
		schema := &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "dynamic", LabelNames: []string{"name"}}}}
		for _, name := range attrs {
			schema.Attributes = append(schema.Attributes, hcl.AttributeSchema{Name: name})
		}
		if typ == "aws_security_group" {
			schema.Blocks = append(schema.Blocks, hcl.BlockHeaderSchema{Type: "ingress"})
		}
		if typ == "aws_instance" {
			schema.Blocks = append(schema.Blocks, hcl.BlockHeaderSchema{Type: "metadata_options"})
		}
		body, _, ds := block.Body.PartialContent(schema)
		if ds.HasErrors() {
			a.Incomplete = true
			continue
		}
		value := func(attr *hcl.Attribute) (cty.Value, bool) {
			if attr == nil {
				return cty.NilVal, false
			}
			if static != nil {
				v, ok := staticValue(attr.Expr, static, 0)
				if !ok {
					a.Incomplete = true
					return cty.NilVal, false
				}
				return v, true
			}
			// JSON expressions may contain HCL templates, including escaped
			// interpolation markers. Only evaluate literal JSON values here.
			if !literalJSON(attr.Expr.Range().SliceBytes(raw)) {
				a.Incomplete = true
				return cty.NilVal, false
			}
			v, ds := attr.Expr.Value(nil)
			if ds.HasErrors() || !v.IsWhollyKnown() || v.IsNull() {
				a.Incomplete = true
				return cty.NilVal, false
			}
			return v, true
		}
		for name, attr := range body.Attributes {
			if name == "count" || name == "for_each" {
				a.Incomplete = true
				continue
			}
			v, ok := value(attr)
			if !ok {
				continue
			}
			line := attr.Range.Start.Line
			if v.Type() == cty.Bool {
				b := v.True()
				switch {
				case typ == "aws_s3_bucket_public_access_block" && !b:
					a.add("iac-tf-s3-public-block", path, line)
				case (typ == "aws_db_instance" || typ == "aws_rds_cluster") && name == "publicly_accessible" && b:
					a.add("iac-tf-db-public", path, line)
				case (typ == "aws_db_instance" || typ == "aws_rds_cluster") && name == "storage_encrypted" && !b:
					a.add("iac-tf-db-encryption", path, line)
				}
			} else if v.Type() == cty.String {
				s := v.AsString()
				if typ == "aws_s3_bucket" && name == "acl" && (s == "public-read" || s == "public-read-write") {
					a.add("iac-tf-s3-public-acl", path, line)
				}
				if typ == "aws_vpc_security_group_ingress_rule" && (s == "0.0.0.0/0" || s == "::/0") {
					a.add("iac-tf-ingress-world", path, line)
				}
			}
			if typ == "aws_security_group_rule" && (name == "cidr_blocks" || name == "ipv6_cidr_blocks") {
				kind, known := value(body.Attributes["type"])
				if known && kind.Type() == cty.String && kind.AsString() == "ingress" && worldCIDR(v) {
					a.add("iac-tf-ingress-world", path, line)
				}
			}
		}
		for _, nested := range body.Blocks {
			if nested.Type == "dynamic" {
				a.Incomplete = true
				continue
			}
			names := []string{"cidr_blocks", "ipv6_cidr_blocks"}
			if nested.Type == "metadata_options" {
				names = []string{"http_tokens"}
			}
			ns := &hcl.BodySchema{}
			for _, n := range names {
				ns.Attributes = append(ns.Attributes, hcl.AttributeSchema{Name: n})
			}
			content, _, ds := nested.Body.PartialContent(ns)
			if ds.HasErrors() {
				a.Incomplete = true
				continue
			}
			for name, attr := range content.Attributes {
				v, ok := value(attr)
				if !ok {
					continue
				}
				if nested.Type == "ingress" && worldCIDR(v) {
					a.add("iac-tf-ingress-world", path, attr.Range.Start.Line)
				}
				if name == "http_tokens" && v.Type() == cty.String && v.AsString() == "optional" {
					a.add("iac-tf-imdsv1", path, attr.Range.Start.Line)
				}
			}
		}
	}
}

func literalJSON(raw []byte) bool {
	if len(raw) > 256<<10 || !json.Valid(raw) {
		return false
	}
	var value any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&value) != nil {
		return false
	}
	var literal func(any, int) bool
	literal = func(v any, depth int) bool {
		if depth > 48 {
			return false
		}
		switch x := v.(type) {
		case string:
			return !strings.Contains(x, "${") && !strings.Contains(x, "%{")
		case []any:
			if len(x) > 256 {
				return false
			}
			for _, item := range x {
				if !literal(item, depth+1) {
					return false
				}
			}
		case map[string]any:
			if len(x) > 256 {
				return false
			}
			for k, item := range x {
				if !literal(k, depth+1) || !literal(item, depth+1) {
					return false
				}
			}
		}
		return true
	}
	return literal(value, 0)
}

func worldCIDR(v cty.Value) bool {
	if !(v.Type().IsTupleType() || v.Type().IsListType() || v.Type().IsSetType()) {
		return false
	}
	for it := v.ElementIterator(); it.Next(); {
		_, item := it.Element()
		if item.IsKnown() && !item.IsNull() && item.Type() == cty.String {
			s := item.AsString()
			if s == "0.0.0.0/0" || s == "::/0" {
				return true
			}
		}
	}
	return false
}
