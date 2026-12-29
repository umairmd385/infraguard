package bootstrap

import (
	"strings"
	"testing"
)

func TestGeneratedCollectorsRequireUnsafeOptIn(t *testing.T) {
	script := string(runScript(Options{Host: "node", Cluster: "prod", Account: "123456789012"}, nil, "", "prod"))
	for _, gate := range []string{
		"legacy_allowed host.yaml && needs host.yaml",
		"legacy_allowed k8s.yaml && needs k8s.yaml",
		"legacy_allowed aws.yaml && needs aws.yaml",
		"INFRAGUARD_UNSAFE_LEGACY_COLLECTION:-",
	} {
		if !strings.Contains(script, gate) {
			t.Errorf("missing gate %q", gate)
		}
	}
}
