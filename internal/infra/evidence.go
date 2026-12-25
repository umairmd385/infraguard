package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// source says which snapshot file a finding's evidence points into.
type source struct {
	input string
	at    time.Time // when the data was collected; zero if unknown
	doc   any       // the file as decoded, to tell what it has
}

func newSource(raw []byte, meta *SnapshotMetadata) source {
	sum := sha256.Sum256(raw)
	s := source{input: hex.EncodeToString(sum[:])}
	if meta != nil {
		s.at, _ = time.Parse(time.RFC3339, meta.ExportedAt) // zero on error
	}
	_ = json.Unmarshal(raw, &s.doc) // the strict decoder has accepted raw
	return s
}

// item is the evidence that the snapshot holds fields at pointer, a JSON
// Pointer (RFC 6901). A field the file does not have there is left out, though
// the rule read its zero value. It is nil if the record cannot be captured: the
// finding is then kept without it.
func (s source) item(pointer string, fields map[string]string) []findings.Evidence {
	data := map[string]string{"input": s.input, "pointer": pointer}
	target := s.lookup(pointer)
	for k, v := range fields {
		if has(target, k) {
			data[k] = v
		}
	}
	e, err := findings.NewEvidence("snapshot_item", data, s.at)
	if err != nil {
		return nil
	}
	return []findings.Evidence{e}
}

// lookup returns what the file holds at pointer, nil if nothing. The pointers
// built here need no unescaping.
func (s source) lookup(pointer string) any {
	v := s.doc
	for _, token := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		switch node := v.(type) {
		case map[string]any:
			v = node[token]
		case []any:
			i, err := strconv.Atoi(token)
			if err != nil || i < 0 || i >= len(node) {
				return nil
			}
			v = node[i]
		default:
			return nil
		}
	}
	return v
}

// has reports whether field k of the item at target comes from the file. count
// and annotation.nginx are derived from it rather than copied.
func has(target any, k string) bool {
	switch k {
	case "count", "annotation.nginx":
		return true
	case "value":
		return target != nil
	}
	obj, _ := target.(map[string]any)
	if name, ok := strings.CutPrefix(k, "annotation."); ok {
		obj, _ = obj["annotations"].(map[string]any)
		k = name
	}
	return obj[k] != nil
}

// at points to element i of the list at path.
func at(path string, i int) string { return path + "/" + strconv.Itoa(i) }

func joinPorts(ports []int) string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(p)
	}
	return strings.Join(out, ",")
}

// joinRanges writes each range as protocol:from-to.
func joinRanges(ranges []PortRange) string {
	out := make([]string, len(ranges))
	for i, r := range ranges {
		out[i] = fmt.Sprintf("%s:%d-%d", r.Protocol, r.From, r.To)
	}
	return strings.Join(out, ",")
}
