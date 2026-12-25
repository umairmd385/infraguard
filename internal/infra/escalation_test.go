package infra_test

import (
	"errors"
	"testing"

	"github.com/umairmd385/infraguard/internal/infra"
)

// The decoder is strict, so what the collector writes must be declared.
func TestParseK8sSnapshotReadsPowers(t *testing.T) {
	const raw = `{"metadata":{"powers_recorded":true},"rbac_bindings":[{"name":"crb/x","subject":"User:a",
		"system_subject":false,"cluster_admin":false,"wildcard_rules":false,"grants_secrets":false,
		"powers":[{"power":"exec","limited":true}]}]}`
	s, err := infra.ParseK8sSnapshot([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !s.Metadata.PowersRecorded {
		t.Error("powers_recorded not read")
	}
	if p := s.RBACBindings[0].Powers; len(p) != 1 || p[0].Power != "exec" || !p[0].Limited {
		t.Errorf("powers = %+v", p)
	}
	old, err := infra.ParseK8sSnapshot([]byte(`{"metadata":{},"rbac_bindings":[]}`))
	if err != nil || old.Metadata.PowersRecorded {
		t.Errorf("old snapshot: recorded=%v err=%v", old.Metadata.PowersRecorded, err)
	}
	_, err = infra.ParseK8sSnapshot([]byte(`{"rbac_bindings":[{"powers":[{"power":"exec","verb":"x"}]}]}`))
	if !errors.Is(err, infra.ErrSnapshot) {
		t.Errorf("unknown field in a power: err = %v", err)
	}
}
