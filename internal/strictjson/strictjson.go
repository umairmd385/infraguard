// Package strictjson rejects duplicate object keys and excessively complex JSON.
package strictjson

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// Valid checks syntax, key uniqueness and bounded nesting before decoding.
func Valid(raw []byte) bool {
	return ValidWithLimit(raw, 500000)
}

// ValidWithLimit permits a separate bounded node budget for larger reports.
func ValidWithLimit(raw []byte, maxNodes int) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	nodes := 0
	var value func(int) bool
	value = func(depth int) bool {
		nodes++
		if depth > 64 || nodes > maxNodes {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			keys := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				name, ok := k.(string)
				name = strings.ToLower(name)
				if err != nil || !ok || keys[name] {
					return false
				}
				keys[name] = true
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case '[':
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		}
		return false
	}
	return value(0) && d.Decode(new(any)) == io.EOF
}
