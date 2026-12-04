package config

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// Structural limits (RESOURCE-LIMITS).
const (
	MaxBytes      = 256 << 10
	maxDepth      = 10
	maxCollection = 1000
	maxNodes      = 10000
	maxScalar     = 4096
)

var lineInMessage = regexp.MustCompile(`line (\d+)`)

// syntaxError keeps only the line number: parser messages can quote input.
func syntaxError(err error) *Error {
	line := 0
	if m := lineInMessage.FindStringSubmatch(err.Error()); m != nil {
		line, _ = strconv.Atoi(m[1])
	}
	return invalid("", line, "YAML syntax error")
}

// parseTree returns the root mapping of a single strict YAML document
// (ADR-0005).
func parseTree(data []byte) (root *yaml.Node, err error) {
	if len(data) > MaxBytes {
		return nil, invalid("", 0, "file exceeds the size limit")
	}
	defer func() {
		if recover() != nil {
			root, err = nil, invalid("", 0, "internal parser failure")
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, invalid("", 0, "no document")
		}
		return nil, syntaxError(err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, invalid("", 0, "exactly one YAML document is allowed")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, invalid("", 0, "document must be a mapping")
	}
	nodes := 0
	if e := checkNode(doc.Content[0], 1, &nodes); e != nil {
		return nil, e
	}
	return doc.Content[0], nil
}

func checkNode(n *yaml.Node, depth int, nodes *int) *Error {
	*nodes++
	switch {
	case *nodes > maxNodes:
		return invalid("", n.Line, "too many elements")
	case n.Kind == yaml.AliasNode:
		return invalid("", n.Line, "aliases are not allowed")
	case n.Anchor != "":
		return invalid("", n.Line, "anchors are not allowed")
	case n.Style&yaml.TaggedStyle != 0:
		return invalid("", n.Line, "explicit tags are not allowed")
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if len(n.Value) > maxScalar {
			return invalid("", n.Line, "value is too long")
		}
		switch n.ShortTag() {
		case "!!str", "!!int", "!!float", "!!bool":
			return nil
		case "!!null":
			return invalid("", n.Line, "null is not allowed")
		}
		return invalid("", n.Line, "unsupported value type (quote it if it is text)")
	case yaml.MappingNode, yaml.SequenceNode:
		if depth > maxDepth {
			return invalid("", n.Line, "nesting is too deep")
		}
		size := len(n.Content)
		if n.Kind == yaml.MappingNode {
			size /= 2
			seen := map[string]bool{}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" {
					return invalid("", k.Line, "keys must be plain text")
				}
				if seen[k.Value] {
					return invalid("", k.Line, "duplicate key")
				}
				seen[k.Value] = true
			}
		}
		if size > maxCollection {
			return invalid("", n.Line, "collection has too many elements")
		}
		for _, c := range n.Content {
			if err := checkNode(c, depth+1, nodes); err != nil {
				return err
			}
		}
		return nil
	}
	return invalid("", n.Line, "unsupported YAML construct")
}
