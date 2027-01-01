package intelligence

import (
	"reflect"
	"testing"
)

func TestGraphDeterminismAndRisk(t *testing.T) {
	a := Entry{Source: "s", Resource: "r", Rule: "one", Key: "a", Severity: "high", Confidence: "medium", Evidence: "sha256:abc", Criticality: "high"}
	b := Entry{Source: "s", Resource: "r", Rule: "two", Key: "b", Severity: "medium", Confidence: "high", Evidence: "sha256:abc", Accepted: true}
	x, y := Build([]Entry{a, b}), Build([]Entry{b, a})
	if !reflect.DeepEqual(x, y) {
		t.Fatal("order depends on input")
	}
	if len(x.Risks) != 2 || len(x.Edges) != 3 || x.Risks[0].Score != 80 || x.Risks[1].Score != 35 {
		t.Fatalf("%+v", x)
	}
	for _, e := range x.Edges {
		if e.Basis != "observed" || e.Evidence == "" {
			t.Fatalf("invalid edge %+v", e)
		}
	}
	if len(Controls("unmapped")) != 0 {
		t.Fatal("invented control mapping")
	}
}

func TestDeclaredDependencyLinks(t *testing.T) {
	assets := []Asset{{Source: "s", Resource: "a", Kind: "package", Evidence: "sha256:x"}, {Source: "s", Resource: "b", Kind: "package", Evidence: "sha256:x"}}
	links := []Link{{Source: "s", From: "a", To: "b", Relation: "depends_on", Evidence: "sha256:x"}}
	r := BuildWithLinks(nil, assets, links)
	if r.Truncated || len(r.Assets) != 2 || len(r.Edges) != 3 {
		t.Fatalf("%+v", r)
	}
	links[0].To = "missing"
	if !BuildWithLinks(nil, assets, links).Truncated {
		t.Fatal("missing endpoint not reported")
	}
}
