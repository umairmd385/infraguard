package kubecollect

import (
	"bytes"
	"context"
	"testing"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/netguard"
)

func TestNativeNetworkDeclaredCoverage(t *testing.T) {
	f := &fakeCluster{body: map[netguard.ClusterRead]string{
		netguard.ClusterNetworkPolicies: `{"items":[{"metadata":{"namespace":"default","name":"deny"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}]}`,
		netguard.ClusterServices:        `{"items":[{"metadata":{"namespace":"default","name":"web","annotations":{"token":"SYNTHETIC_SECRET"}},"spec":{"type":"LoadBalancer","ports":[{"port":443,"targetPort":8443}]}}]}`,
		netguard.ClusterIngresses:       `{"items":[{"metadata":{"namespace":"default","name":"web"},"spec":{"tls":[{}],"rules":[{"http":{"paths":[{"backend":{"service":{"name":"web"}}}]}}]}}]}`,
	}}
	raw, err := collect(context.Background(), f, []string{"k8s-network"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := infra.ParseK8sSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("SYNTHETIC_SECRET")) || len(snap.NetworkPolicies) != 1 || snap.NetworkPolicies[0].DefaultDenyIngress == nil || !*snap.NetworkPolicies[0].DefaultDenyIngress || !*snap.NetworkPolicies[0].DefaultDenyEgress || len(snap.Services) != 1 || len(snap.Ingresses) != 1 {
		t.Fatalf("%s", raw)
	}
}

func TestNativeNetworkDeniedIsIncomplete(t *testing.T) {
	f := &fakeCluster{body: map[netguard.ClusterRead]string{netguard.ClusterServices: `{"items":[]}`, netguard.ClusterIngresses: `{"items":[]}`}, onRead: func(r netguard.ClusterRead) error {
		if r == netguard.ClusterNetworkPolicies {
			return netguard.ErrCluster
		}
		return nil
	}}
	raw, err := collect(context.Background(), f, []string{"k8s-network"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := infra.ParseK8sSnapshot(raw)
	if err != nil || snap.NetworkPolicies != nil || !bytes.Contains(raw, []byte("network_policies")) {
		t.Fatalf("%s %v", raw, err)
	}
}

func TestNativeNetworkAllowAllOverridesDefaultDeny(t *testing.T) {
	f := &fakeCluster{body: map[netguard.ClusterRead]string{
		netguard.ClusterNetworkPolicies: `{"items":[{"metadata":{"namespace":"default","name":"deny"},"spec":{"podSelector":{},"policyTypes":["Ingress"]}},{"metadata":{"namespace":"default","name":"allow"},"spec":{"podSelector":{"matchLabels":{"app":"web"}},"ingress":[{}]}}]}`,
		netguard.ClusterServices:        `{"items":[]}`,
		netguard.ClusterIngresses:       `{"items":[]}`,
	}}
	raw, err := collect(context.Background(), f, []string{"k8s-network"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := infra.ParseK8sSnapshot(raw)
	if err != nil || len(snap.NetworkPolicies) != 1 || snap.NetworkPolicies[0].DefaultDenyIngress == nil || *snap.NetworkPolicies[0].DefaultDenyIngress {
		t.Fatalf("%s %v", raw, err)
	}
}
