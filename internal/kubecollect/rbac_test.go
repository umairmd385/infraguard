package kubecollect

import (
	"bytes"
	"context"
	"testing"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

func TestNativeRBACResolvesAndBoundsGrants(t *testing.T) {
	f := &fakeCluster{body: map[netguard.ClusterRead]string{
		netguard.ClusterRoles:               `{"items":[{"metadata":{"namespace":"prod","name":"reader"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"],"resourceNames":["one"]}]}]}`,
		netguard.ClusterClusterRoles:        `{"items":[{"metadata":{"name":"cluster-admin"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}`,
		netguard.ClusterRoleBindings:        `{"items":[{"metadata":{"namespace":"prod","name":"read"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"reader"},"subjects":[{"kind":"ServiceAccount","name":"app"}]}]}`,
		netguard.ClusterClusterRoleBindings: `{"items":[{"metadata":{"name":"admin"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}]}`,
		netguard.ClusterServiceAccounts:     `{"items":[{"metadata":{"namespace":"prod","name":"app","annotations":{"eks.amazonaws.com/role-arn":"arn:aws:iam::123456789012:role/app","unrelated":"SYNTHETIC_SECRET"}}}]}`,
	}}
	raw, err := collect(context.Background(), f, []string{"k8s-rbac", "k8s-identity"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("SYNTHETIC_SECRET")) {
		t.Fatal("annotation leaked")
	}
	snap, err := infra.ParseK8sSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Metadata.PowersRecorded || len(snap.RBACBindings) != 2 || !snap.RBACBindings[0].GrantsSecrets || !snap.RBACBindings[1].ClusterAdmin || !snap.RBACBindings[1].WildcardRules || len(snap.ServiceAccounts) != 1 {
		t.Fatalf("unexpected snapshot %s", raw)
	}
}

func TestNativeRBACMissingRoleAndDeniedRead(t *testing.T) {
	f := &fakeCluster{body: map[netguard.ClusterRead]string{
		netguard.ClusterRoles: `{"items":[]}`, netguard.ClusterClusterRoles: `{"items":[]}`,
		netguard.ClusterRoleBindings: `{"items":[{"metadata":{"namespace":"prod","name":"missing"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"absent"},"subjects":[{"kind":"User","name":"alice"}]}]}`,
	}, onRead: func(r netguard.ClusterRead) error {
		if r == netguard.ClusterClusterRoleBindings {
			return netguard.ErrCluster
		}
		return nil
	}}
	raw, err := collect(context.Background(), f, []string{"k8s-rbac"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := infra.ParseK8sSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Metadata.PowersRecorded || !bytes.Contains(raw, []byte("rbac_bindings")) {
		t.Fatalf("false completeness %s", raw)
	}
}

func TestPowerLimitsAndSubresources(t *testing.T) {
	_, _, _, p := powersFor([]policyRule{
		{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}, ResourceNames: []string{"a"}},
		{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
		{APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, Verbs: []string{"create"}, ResourceNames: []string{"a"}},
	})
	if len(p) != 2 || p[0].Power != "exec" || p[0].Limited || p[1].Power != "mint-tokens" || !p[1].Limited {
		t.Fatalf("%+v", p)
	}
}
