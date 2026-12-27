package infra

import (
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func evalServices(t *testing.T, services ...string) (findings.Check, []findings.Finding) {
	t.Helper()
	snap, err := ParseK8sSnapshot([]byte(`{"workloads":[],"rbac_bindings":[],"network_policies":[],"ingresses":[],"gateways":[],"http_routes":[],
		"services":[` + strings.Join(services, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	checks, finds := EvaluateK8s("c1", []string{"k8s-network"}, snap)
	i := slices.IndexFunc(checks, func(c findings.Check) bool { return c.ID == "k8s.exposure" })
	return checks[i], finds
}

func service(name, ports, image string) string {
	return `{"namespace":"p","name":"` + name + `","type":"ClusterIP","load_balancer_class":"","source_ranges":[],"annotations":{},` +
		`"ports":[` + ports + `],"images":["` + image + `"]}`
}

// An admin tool or data store needs no external route to be reached by a
// compromised pod.
func TestInternalAdminToolsAreFlagged(t *testing.T) {
	const custom = "registry.example/team/kong-custom@sha256:ab"
	_, finds := evalServices(t,
		service("kong-edge", "8000,8001,8443,8444", custom),
		service("gateway-admin", "80,8444", "kong/kong-gateway:3.9"),
		service("kong-proxy", "8000,8443", "kong:3.9"),
		service("billing", "8001", "example/billing:1"),
		service("cache", "6379", "bitnami/redis:7"),
		service("argocd-redis", "6379", "example/mirror:1"),
		service("redis-exporter", "9121", "oliver006/redis_exporter:1"),
		service("db-console", "80", "dpage/pgadmin4:8"),
		service("redisinsight", "5540", "example/ri:1"),
		service("web", "80", "nginx"),
	)
	var keys []string
	for _, f := range finds {
		if strings.HasPrefix(f.Key, "k8s-internal-admin:") {
			keys = append(keys, f.Key)
			if f.State != findings.Warning || len(f.Evidence) == 0 {
				t.Errorf("%s: %s with %d evidence items", f.Key, f.State, len(f.Evidence))
			}
		}
	}
	slices.Sort(keys)
	want := []string{
		"k8s-internal-admin:p/argocd-redis", "k8s-internal-admin:p/cache", "k8s-internal-admin:p/db-console",
		"k8s-internal-admin:p/gateway-admin", "k8s-internal-admin:p/kong-edge", "k8s-internal-admin:p/redisinsight",
	}
	if !slices.Equal(keys, want) {
		t.Errorf("got %v, want %v", keys, want)
	}
}

// Without its ports a service may or may not offer Kong's admin API.
func TestServicesWithoutPortsAreUnknown(t *testing.T) {
	c, _ := evalServices(t, `{"namespace":"p","name":"web","type":"ClusterIP","load_balancer_class":"","source_ranges":[],"annotations":{},"images":[]}`)
	if c.Completeness != findings.Partial {
		t.Errorf("got %s/%s", c.State, c.Completeness)
	}
}
