package infra

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func evalNetwork(t *testing.T, policies string) (findings.Check, []string) {
	t.Helper()
	snap, err := ParseK8sSnapshot([]byte(`{"workloads":[],"rbac_bindings":[],"network_policies":[` + policies + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, finds := EvaluateK8s("c1", []string{"k8s-network"}, snap)
	var keys []string
	for _, f := range finds {
		if f.CheckID == "k8s.network" {
			keys = append(keys, f.Key)
		}
	}
	slices.Sort(keys)
	i := slices.IndexFunc(checks, func(c findings.Check) bool { return c.ID == "k8s.network" })
	return checks[i], keys
}

// A policy in a namespace is not proof that its traffic is restricted, and a
// snapshot cannot show that the cluster enforces any policy at all.
func TestNetworkPolicyPresenceIsNotAPass(t *testing.T) {
	const unverified = "k8s-netpol-enforcement-unverified"
	for _, tc := range []struct {
		name, policies string
		state          findings.State
		keys           []string
	}{
		{"both directions denied by default",
			`{"namespace":"a","policy_count":1,"default_deny_ingress":true,"default_deny_egress":true}`,
			findings.Warning, []string{unverified}},
		{"egress open",
			`{"namespace":"a","policy_count":1,"default_deny_ingress":true,"default_deny_egress":false}`,
			findings.Warning, []string{"k8s-namespace-egress-open:a", unverified}},
		{"both open",
			`{"namespace":"a","policy_count":3,"default_deny_ingress":false,"default_deny_egress":false}`,
			findings.Warning, []string{"k8s-namespace-egress-open:a", "k8s-namespace-ingress-open:a", unverified}},
		{"no policy keeps its one finding",
			`{"namespace":"a","policy_count":0,"default_deny_ingress":false,"default_deny_egress":false}`,
			findings.Warning, []string{"k8s-default-allow-namespace:a"}},
	} {
		c, keys := evalNetwork(t, tc.policies)
		if c.State != tc.state || c.Completeness != findings.Complete || !slices.Equal(keys, tc.keys) {
			t.Errorf("%s: got %s/%s %v, want %s %v", tc.name, c.State, c.Completeness, keys, tc.state, tc.keys)
		}
	}
}

// An older snapshot does not say what its policies deny, which is not "open"
// and not a pass.
func TestNetworkPolicyOlderSnapshotIsUnknown(t *testing.T) {
	c, keys := evalNetwork(t, `{"namespace":"a","policy_count":0}`)
	if c.Completeness != findings.Partial || !slices.Equal(keys, []string{"k8s-default-allow-namespace:a"}) {
		t.Errorf("no policy: got %s/%s %v", c.State, c.Completeness, keys)
	}
	c, keys = evalNetwork(t, `{"namespace":"a","policy_count":1}`)
	if c.Completeness != findings.Partial || !slices.Equal(keys, []string{"k8s-netpol-enforcement-unverified"}) {
		t.Errorf("with policy: got %s/%s %v", c.State, c.Completeness, keys)
	}
}

func TestNetworkPolicyEnforcementCountsEveryNamespace(t *testing.T) {
	var list []string
	for i := range 10 {
		list = append(list, fmt.Sprintf(`{"namespace":"n%d","policy_count":1,"default_deny_ingress":true,"default_deny_egress":true}`, i))
	}
	snap, err := ParseK8sSnapshot([]byte(`{"workloads":[],"rbac_bindings":[],"network_policies":[` + strings.Join(list, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateK8s("c1", []string{"k8s-network"}, snap)
	if got := dataOf(finds, "k8s-netpol-enforcement-unverified", 0)["count"]; got != "10" {
		t.Errorf("count = %q, want 10", got)
	}
}
