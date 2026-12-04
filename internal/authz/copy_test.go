package authz

import (
	"errors"
	"net/netip"
	"testing"
)

// Run is meant to be used by pointer. A copied value must still be the same
// lifecycle: no independent authorization, no revival, no escape.
func TestCopiedRunValueSharesOneLifecycle(t *testing.T) {
	addr := netip.MustParseAddr("10.1.0.1")
	allows := func(r *Run) bool {
		return r.AllowsName("app.corp.example") || r.AllowsAddressTarget(addr) ||
			r.ScopePermitsDestination(addr) || len(r.Domains()) != 0 || r.Check() == nil
	}
	for name, end := range map[string]func(original, copied *Run){
		"cancel original": func(o, _ *Run) { o.Cancel() },
		"cancel copy":     func(_, c *Run) { c.Cancel() },
	} {
		_, _, original := guarded(t)
		value := *original
		copied := &value
		if copied.RunID() != original.RunID() || copied.Context() != original.Context() {
			t.Fatalf("%s: copy is a different run", name)
		}
		end(original, copied)
		if allows(original) || allows(copied) {
			t.Errorf("%s: something is still permitted", name)
		}
		late := *original
		if allows(&late) || !errors.Is(late.Check(), ErrCancelled) {
			t.Errorf("%s: copying an ended run revived it", name)
		}
	}
	// A change seen through the copy ends the original too.
	f, _, original := guarded(t)
	value := *original
	f.grantsBody += "# edit\n"
	f.flush()
	if !errors.Is(value.Check(), ErrChanged) || allows(original) {
		t.Error("copy and original diverged")
	}
}
