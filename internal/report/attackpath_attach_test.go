package report

import (
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

// A port open on a group attached to nothing starts no attack chain.
func TestUnattachedGroupStartsNoChain(t *testing.T) {
	for attached, want := range map[string]int{"0": 0, "1": 1} {
		s, err := infra.ParseAWSSnapshot([]byte(`{"metadata":{"world_ports_complete":true},"security_groups":[{"id":"sg-1","default_vpc":false,"ingress_world":true,"all_ports":false,"ports":[11434],"port_ranges":[],"interfaces":` + attached + `}],"ec2_instances":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, found := infra.EvaluateAWS("123456789012", []string{"aws-vpc"}, s)
		n := 0
		for _, c := range AnalyzeAttackPaths([]findings.Report{{Findings: found}}).Chains {
			if c.ID == "chain.shadow-ai-abuse" {
				n++
			}
		}
		if n != want {
			t.Errorf("attached %s: %d chains, want %d", attached, n, want)
		}
	}
}
