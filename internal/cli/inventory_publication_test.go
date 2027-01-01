package cli

import (
	"errors"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/inventory"
)

func TestUncertainInventoryAbortsAssessment(t *testing.T) {
	var got engine.Results
	err := persistInventory("unused", nil, &got, func(string, []findings.DiscoveredAsset) (inventory.File, bool, error) {
		return inventory.File{}, false, inventory.ErrPublicationUncertain
	})
	if !errors.Is(err, inventory.ErrPublicationUncertain) || !got.Internal {
		t.Fatalf("failure not propagated: %v, internal=%v", err, got.Internal)
	}
	if summary := engine.Summarise(got); summary.Execution != "aborted" {
		t.Fatalf("execution classified as %s", summary.Execution)
	}
}
