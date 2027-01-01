package kubecollect

import (
	"encoding/json"
	"testing"
)

func TestEphemeralContainersAndEffectiveUser(t *testing.T) {
	zero := int64(0)
	nonroot := true
	p := pod{Metadata: metadata{Name: "demo", Namespace: "default"}}
	p.Spec.SecurityContext.RunAsNonRoot = &nonroot
	p.Spec.SecurityContext.RunAsUser = &zero
	var ephemeral container
	ephemeral.SecurityContext.Privileged = &nonroot
	p.Spec.EphemeralContainers = []container{ephemeral}
	raw, err := buildSnapshot("cluster", "2026-01-01T00:00:00Z", []namespace{{Metadata: metadata{Name: "default"}}}, []pod{p})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Workloads []struct {
			Privileged bool `json:"privileged"`
			NonRoot    bool `json:"run_as_non_root"`
		} `json:"workloads"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Workloads) != 1 || !doc.Workloads[0].Privileged || doc.Workloads[0].NonRoot {
		t.Fatal("ephemeral privilege or inherited root UID was lost")
	}
}
