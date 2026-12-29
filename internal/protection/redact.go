package protection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
)

// RedactedExport is a transformed, non-authoritative copy. Source pointers
// identify locations in the original document and under Document in this copy.
type RedactedExport struct {
	Format           string   `json:"format"`
	SourceSHA256     string   `json:"source_sha256"`
	RedactedPointers []string `json:"redacted_pointers"`
	Document         any      `json:"document"`
}

var sensitiveKeys = map[string]bool{
	"password": true, "token": true, "access_token": true, "refresh_token": true,
	"bearer_token": true, "client_secret": true, "private_key": true,
	"secret_access_key": true, "api_key": true, "authorization": true,
	"credentials": true,
}

// Redact masks classified fields and explicitly selected JSON pointers.
// The wrapper cannot be used as an original infrastructure snapshot.
func Redact(kind string, raw []byte, pointers []string) ([]byte, error) {
	if _, err := header(kind); err != nil || len(raw) > MaxPlaintext || len(pointers) > 128 {
		return nil, ErrProtected
	}
	selected := map[string]bool{}
	for _, p := range pointers {
		_, duplicate := selected[p]
		if len(p) < 2 || len(p) > 1024 || p[0] != '/' || duplicate || !validPointer(p) {
			return nil, ErrProtected
		}
		selected[p] = false
	}
	// Track matches separately because a selected path may also be classified.
	matched := map[string]bool{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	nodes := 0
	doc, err := readJSON(dec, 0, &nodes)
	if err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, ErrProtected
	}
	if _, ok := doc.(map[string]any); !ok {
		return nil, ErrProtected
	}
	var masked []string
	pointerBytes := 0
	var walk func(any, string, bool) (any, error)
	walk = func(value any, path string, hide bool) (any, error) {
		if len(path) > 4096 {
			return nil, ErrProtected
		}
		if _, ok := selected[path]; ok {
			matched[path] = true
			hide = true
		}
		switch v := value.(type) {
		case map[string]any:
			for key, child := range v {
				name := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
				next := path + "/" + strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
				result, err := walk(child, next, hide || sensitiveKeys[name])
				if err != nil {
					return nil, err
				}
				v[key] = result
			}
		case []any:
			for i, child := range v {
				index, _ := json.Marshal(i)
				result, err := walk(child, path+"/"+string(index), hide)
				if err != nil {
					return nil, err
				}
				v[i] = result
			}
		default:
			if hide {
				pointerBytes += len(path)
				if len(masked) >= 100000 || pointerBytes > 8<<20 {
					return nil, ErrProtected
				}
				masked = append(masked, path)
				return "[REDACTED]", nil
			}
		}
		return value, nil
	}
	doc, err = walk(doc, "", false)
	if err != nil || len(matched) != len(selected) {
		return nil, ErrProtected
	}
	slices.Sort(masked)
	sum := sha256.Sum256(raw)
	out, err := json.Marshal(RedactedExport{Format: "infraguard-redacted-" + kind + "-v1",
		SourceSHA256: hex.EncodeToString(sum[:]), RedactedPointers: masked, Document: doc})
	if err != nil || len(out) > MaxPlaintext {
		return nil, ErrProtected
	}
	return out, nil
}

func validPointer(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] == '~' {
			if i+1 >= len(p) || p[i+1] != '0' && p[i+1] != '1' {
				return false
			}
			i++
		}
	}
	return true
}

// Reject duplicate keys and bound nesting before constructing the document.
func readJSON(dec *json.Decoder, depth int, nodes *int) (any, error) {
	*nodes++
	if depth > 64 || *nodes > 1000000 {
		return nil, ErrProtected
	}
	token, err := dec.Token()
	if err != nil {
		return nil, ErrProtected
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, ErrProtected
			}
			if _, exists := object[name]; exists {
				return nil, ErrProtected
			}
			value, err := readJSON(dec, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			object[name] = value
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, ErrProtected
		}
		return object, nil
	case '[':
		array := []any{}
		for dec.More() {
			value, err := readJSON(dec, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, ErrProtected
		}
		return array, nil
	}
	return nil, ErrProtected
}
