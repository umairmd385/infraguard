package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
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
	memo  *memo     // nil: nothing is remembered
}

// memo is the evidence one evaluation has built. Many findings can rest on one
// item with a long list, which would otherwise be joined, redacted and hashed
// for each of them.
type memo struct {
	items map[string][]builtItem // by pointer
	lists map[string]string      // by pointer
}

type builtItem struct {
	fields map[string]string
	out    []findings.Evidence
}

// remembering is s with a new memo, for one evaluation.
func (s source) remembering() source {
	s.memo = &memo{items: map[string][]builtItem{}, lists: map[string]string{}}
	return s
}

// list is what join makes of the list at pointer.
func (s source) list(pointer string, join func() string) string {
	if s.memo == nil {
		return join()
	}
	v, ok := s.memo.lists[pointer]
	if !ok {
		v = join()
		s.memo.lists[pointer] = v
	}
	return v
}

func newSource(raw []byte, meta *SnapshotMetadata) source {
	sum := sha256.Sum256(raw)
	s := source{input: hex.EncodeToString(sum[:])}
	if meta != nil {
		at, _ := time.Parse(time.RFC3339, meta.ExportedAt) // zero on error
		// The offset can move it out of the years that JSON can hold.
		if y := at.UTC().Year(); y >= 0 && y <= 9999 {
			s.at = at
		}
	}
	_ = json.Unmarshal(raw, &s.doc) // the strict decoder has accepted raw
	return s
}

// item is the evidence that the snapshot holds fields at pointer, a JSON
// Pointer (RFC 6901). A field the file does not have there is left out, though
// the rule read its zero value. It is nil if the record cannot be captured: the
// finding is then kept without it.
func (s source) item(pointer string, fields map[string]string) []findings.Evidence {
	if s.memo == nil {
		return s.build(pointer, fields)
	}
	built := s.memo.items[pointer]
	if i := slices.IndexFunc(built, func(b builtItem) bool { return maps.Equal(b.fields, fields) }); i >= 0 {
		return slices.Clone(built[i].out)
	}
	out := s.build(pointer, fields)
	s.memo.items[pointer] = append(built, builtItem{maps.Clone(fields), out})
	return slices.Clone(out)
}

func (s source) build(pointer string, fields map[string]string) []findings.Evidence {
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

// ref is an item of the snapshot that a finding rests on.
type ref struct {
	pointer string
	fields  map[string]string
	keep    bool // it is shown even where not all fit
}

// maxItems is the most evidence a finding may carry.
const maxItems = 8

// items is the evidence for refs, one item per pointer. Where more than maxItems
// apply, the last that need not be kept are left out and the first carries the
// count of them all.
func (s source) items(refs ...ref) []findings.Evidence {
	var list []ref
	for _, r := range refs {
		i := slices.IndexFunc(list, func(have ref) bool { return have.pointer == r.pointer })
		if i < 0 {
			i = len(list)
			list = append(list, ref{pointer: r.pointer, fields: map[string]string{}})
		}
		maps.Copy(list[i].fields, r.fields)
		list[i].keep = list[i].keep || r.keep
	}
	if total := len(list); total > maxItems {
		for i := total - 1; i > 0 && len(list) > maxItems; i-- {
			if !list[i].keep {
				list = slices.Delete(list, i, i+1)
			}
		}
		list[0].fields["count"] = strconv.Itoa(total)
	}
	var out []findings.Evidence
	for _, r := range list {
		out = append(out, s.item(r.pointer, r.fields)...)
	}
	return out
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

// has reports whether field k of the item at target comes from the file. count,
// annotation.alb and annotation.nginx are derived from it rather than copied.
func has(target any, k string) bool {
	switch k {
	case "count", "annotation.alb", "annotation.nginx":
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

// joinPowers writes each power as its name, with :limited if it is.
func joinPowers(powers []k8sPower) string {
	out := make([]string, len(powers))
	for i, p := range powers {
		out[i] = p.Power
		if p.Limited {
			out[i] += ":limited"
		}
	}
	return strings.Join(out, ",")
}

// objectName writes a parent or backend as [namespace/]name[#section][@port].
func objectName(namespace, name, section string, port int) string {
	if namespace != "" {
		name = namespace + "/" + name
	}
	if section != "" {
		name += "#" + section
	}
	if port != 0 {
		name += "@" + strconv.Itoa(port)
	}
	return name
}

// annotated adds to fields those of names that annotations has.
func annotated(fields, annotations map[string]string, names ...string) map[string]string {
	for _, name := range names {
		if v, ok := annotations[name]; ok {
			fields["annotation."+name] = v
		}
	}
	return fields
}

// workload is workload i, with the fields a rule read beside its name.
func (snap K8sSnapshot) workload(i int, fields map[string]string) ref {
	w := snap.Workloads[i]
	fields["namespace"], fields["name"] = w.Namespace, w.Name
	return ref{pointer: at("/workloads", i), fields: fields}
}

// binding is RBAC binding i, with the fields a rule read beside its subject.
func (snap K8sSnapshot) binding(i int, fields map[string]string) ref {
	b := snap.RBACBindings[i]
	fields["name"], fields["subject"] = b.Name, b.Subject
	fields["system_subject"] = strconv.FormatBool(b.SystemSubject)
	return ref{pointer: at("/rbac_bindings", i), fields: fields}
}

// powers is RBAC binding i as the escalation rules read it.
func (snap K8sSnapshot) powers(i int) ref {
	return snap.binding(i, map[string]string{"powers": snap.src.list(at("/rbac_bindings", i)+"/powers", func() string {
		return joinPowers(snap.RBACBindings[i].Powers)
	})})
}

// accountNames is the service_account_names of workload i.
func (snap K8sSnapshot) accountNames(i int) string {
	return snap.src.list(at("/workloads", i)+"/service_account_names", func() string {
		return strings.Join(snap.Workloads[i].ServiceAccountNames, ",")
	})
}

// LacksEvidence reports a finding whose evidence could not be captured. It is
// kept, and the run has an internal error.
func LacksEvidence(found []findings.Finding) bool {
	return slices.ContainsFunc(found, func(f findings.Finding) bool { return len(f.Evidence) == 0 })
}
