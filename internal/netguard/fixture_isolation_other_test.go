//go:build !linux

package netguard

import "testing"

// Fixture tests that replace the destination policy are supported only where
// the isolation harness is (Linux); elsewhere they fail rather than run unisolated.
func requireIsolatedFixture(t testing.TB) {
	t.Helper()
	t.Fatalf("fixture tests that replace the destination policy need the Linux no-egress harness")
}
