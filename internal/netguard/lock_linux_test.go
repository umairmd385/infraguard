package netguard

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/umairmd385/infraguard/internal/store"
)

// No guard, and so no way to the network, without the report directory's lock.
func TestNoGuardWhileAnotherRunHoldsTheDirectory(t *testing.T) {
	d := newServer(t)
	first, _ := newRun(t, withResolver(d.addr))
	second, _ := newRun(t, withResolver(d.addr))
	root := filepath.Join(filepath.Dir(bundleAt(t, nil)), "reports")
	g, err := Open(first, root)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if other, err := Open(second, root); !errors.Is(err, store.ErrLocked) || other != nil {
		t.Fatalf("%v", err)
	}
	g.Close()
	other, err := Open(second, root)
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
}
