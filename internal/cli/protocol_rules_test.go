package cli

import (
	"testing"

	"github.com/umairmd385/infraguard/internal/planner"
)

func TestProtocolDescriptorsMatchPlanner(t *testing.T) {
	planned := map[string]bool{}
	for _, c := range planner.Catalogue() {
		planned[c.ID] = true
	}
	seen := map[string]bool{}
	for _, r := range protocolRules() {
		if seen[r.ID] || !planned[r.CheckID] || r.ID != r.CheckID ||
			r.Version == "" || r.Title == "" || r.RequiredEvidence == "" ||
			r.Applicability == "" || r.Remediation == "" || r.Limitations == "" || len(r.References) == 0 {
			t.Fatalf("invalid protocol descriptor: %+v", r)
		}
		seen[r.ID] = true
	}
	for id := range planned {
		if !seen[id] {
			t.Errorf("planned protocol check %s has no descriptor", id)
		}
	}
}
