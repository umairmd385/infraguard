package config

import (
	"regexp"
	"slices"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"
)

// Only keys shaped like our own are echoed; anything else might be a secret.
var echoableKey = regexp.MustCompile(`^[a-z][a-z_]{0,39}$`)

// decoder maps the checked tree to typed values and keeps the first error.
type decoder struct{ err *Error }

func (d *decoder) fail(field string, n *yaml.Node, msg string) {
	if d.err == nil {
		line := 0
		if n != nil {
			line = n.Line
		}
		d.err = invalid(field, line, msg)
	}
}

type object struct {
	d    *decoder
	path string
	m    map[string]*yaml.Node
}

func (o object) field(key string) string {
	if o.path == "" {
		return key
	}
	return o.path + "." + key
}

// asObject checks that n is a mapping with only the allowed keys.
func (d *decoder) asObject(path string, n *yaml.Node, allowed ...string) object {
	o := object{d: d, path: path, m: map[string]*yaml.Node{}}
	if n == nil {
		return o
	}
	if n.Kind != yaml.MappingNode {
		d.fail(path, n, "must be a mapping")
		return o
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if !slices.Contains(allowed, k.Value) {
			name := "unknown key"
			if echoableKey.MatchString(k.Value) {
				name = "unknown key " + strconv.Quote(k.Value)
			}
			d.fail(path, k, name)
			continue
		}
		o.m[k.Value] = n.Content[i+1]
	}
	return o
}

func (o object) child(key string, allowed ...string) object {
	return o.d.asObject(o.field(key), o.m[key], allowed...)
}

func (o object) require(keys ...string) {
	for _, k := range keys {
		if o.m[k] == nil {
			o.d.fail(o.field(k), nil, "is required")
		}
	}
}

// scalar returns the node for key if present and of one of the tags.
func (o object) scalar(key, want string, tags ...string) *yaml.Node {
	n := o.m[key]
	if n == nil {
		return nil
	}
	if n.Kind != yaml.ScalarNode || !slices.Contains(tags, n.ShortTag()) {
		o.d.fail(o.field(key), n, "must be "+want)
		return nil
	}
	return n
}

func (o object) str(key, def string) string {
	if n := o.scalar(key, "text", "!!str"); n != nil {
		return n.Value
	}
	return def
}

func (o object) enum(key, def string, allowed ...string) string {
	v := o.str(key, def)
	if v != "" && !slices.Contains(allowed, v) {
		o.d.fail(o.field(key), o.m[key], "is not an accepted value")
	}
	return v
}

func (o object) integer(key string, def, minimum, maximum int) int {
	n := o.scalar(key, "a whole number", "!!int")
	if n == nil {
		return def
	}
	v, err := strconv.Atoi(n.Value)
	if err != nil || v < minimum || v > maximum {
		o.d.fail(o.field(key), n, "must be between "+strconv.Itoa(minimum)+" and "+strconv.Itoa(maximum))
		return def
	}
	return v
}

func (o object) duration(key string, def, maximum time.Duration) time.Duration {
	n := o.scalar(key, "a duration such as 10s", "!!str")
	if n == nil {
		return def
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil || v <= 0 || v > maximum {
		o.d.fail(o.field(key), n, "must be a positive duration no longer than "+maximum.String())
		return def
	}
	return v
}

func (o object) boolean(key string, def bool) bool {
	n := o.scalar(key, "true or false", "!!bool")
	if n == nil {
		return def
	}
	v, err := strconv.ParseBool(n.Value)
	if err != nil {
		o.d.fail(o.field(key), n, "must be true or false")
	}
	return v
}

func (o object) ratio(key string, def float64) float64 {
	n := o.scalar(key, "a number", "!!int", "!!float")
	if n == nil {
		return def
	}
	v, err := strconv.ParseFloat(n.Value, 64)
	// Written so that NaN fails.
	if err != nil || !(v >= 0 && v <= 1) {
		o.d.fail(o.field(key), n, "must be between 0 and 1")
		return def
	}
	return v
}

// list returns the text items of a sequence, or nil when absent.
func (d *decoder) list(field string, n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		d.fail(field, n, "must be a list")
		return nil
	}
	out := []string{}
	for _, item := range n.Content {
		if item.Kind != yaml.ScalarNode || item.ShortTag() != "!!str" {
			d.fail(field, item, "items must be text")
			return nil
		}
		out = append(out, item.Value)
	}
	return out
}

func (o object) list(key string) []string { return o.d.list(o.field(key), o.m[key]) }
