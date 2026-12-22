package infra

import (
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func evalK8s(t *testing.T, raw string, modules ...string) ([]findings.Check, []findings.Finding) {
	t.Helper()
	s, err := ParseK8sSnapshot([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return EvaluateK8s("c1", modules, s)
}

func keysOf(list []findings.Finding, checkID string) []string {
	var out []string
	for _, f := range list {
		if f.CheckID == checkID {
			out = append(out, f.Key)
		}
	}
	slices.Sort(out)
	return out
}

func TestPodSecurityAdmission(t *testing.T) {
	_, finds := evalK8s(t, `{"namespaces":[
		{"name":"open"},{"name":"priv","pod_security_enforce":"privileged"},
		{"name":"ok","pod_security_enforce":"baseline"},{"name":"strict","pod_security_enforce":"restricted"},
		{"name":"kube-system"},{"name":"kube-public"},{"name":"kube-node-lease"}]}`, "k8s-workloads")
	want := []string{"k8s-psa-missing:open", "k8s-psa-privileged:priv"}
	if got := keysOf(finds, "k8s.admission"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSystemAddOnsAreMarkedWithoutChangingIdentity(t *testing.T) {
	_, finds := evalK8s(t, `{"workloads":[{"namespace":"kube-system","name":"daemonset/aws-node","privileged":true,"run_as_non_root":true},
		{"namespace":"app","name":"deployment/api","privileged":true,"run_as_non_root":true}]}`, "k8s-workloads")
	if len(finds) != 2 {
		t.Fatalf("%+v", finds)
	}
	for _, f := range finds {
		system := strings.Contains(f.Key, ":kube-system/")
		if strings.HasPrefix(f.Title, "System add-on: ") != system || f.Severity != "critical" {
			t.Fatalf("title/severity: %q %s", f.Title, f.Severity)
		}
		if f.Fingerprint != findings.Fingerprint("k8s.workloads", "k8s_cluster", "c1", f.Key) || !strings.HasPrefix(f.Key, "k8s-privileged-pod:") {
			t.Fatalf("identity moved: %+v", f)
		}
	}
}

const emptyExposure = `"ingresses":[],"gateways":[],"http_routes":[],"services":[]`

func TestPlainHTTPIngress(t *testing.T) {
	ing := func(name, rest string) string { return `{"namespace":"a","name":"` + name + `"` + rest + `}` }
	raw := `{"gateways":[],"http_routes":[],"services":[],"ingresses":[` + strings.Join([]string{
		ing("bare", ""),
		ing("nginx-tls", `,"class":"nginx","tls":true`),
		ing("nginx-noredirect", `,"class":"nginx","tls":true,"annotations":{"nginx.ingress.kubernetes.io/ssl-redirect":"false"}`),
		ing("nginx-forced", `,"class":"nginx","annotations":{"nginx.ingress.kubernetes.io/force-ssl-redirect":"true"}`),
		ing("other-tls", `,"class":"traefik","tls":true`),
		ing("gce-nohttp", `,"tls":true,"annotations":{"kubernetes.io/ingress.allow-http":"false"}`),
		ing("alb-https-only", `,"class":"alb","annotations":{"alb.ingress.kubernetes.io/certificate-arn":"x"}`),
		ing("alb-redirect", `,"class":"alb","annotations":{"alb.ingress.kubernetes.io/listen-ports":"[{\"HTTP\":80},{\"HTTPS\":443}]","alb.ingress.kubernetes.io/ssl-redirect":"443"}`),
		ing("alb-both", `,"class":"alb","annotations":{"alb.ingress.kubernetes.io/listen-ports":"[{\"HTTP\":80},{\"HTTPS\":443}]"}`),
	}, ",") + `]}`
	_, finds := evalK8s(t, raw, "k8s-network")
	want := []string{"k8s-plain-http-ingress:a/alb-both", "k8s-plain-http-ingress:a/bare",
		"k8s-plain-http-ingress:a/nginx-noredirect", "k8s-plain-http-ingress:a/other-tls"}
	if got := keysOf(finds, "k8s.exposure"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestPlainHTTPGatewayListener(t *testing.T) {
	_, finds := evalK8s(t, `{"ingresses":[],"services":[],
		"gateways":[{"namespace":"g","name":"redir","listeners":[{"name":"web","protocol":"HTTP","port":80},{"name":"tls","protocol":"HTTPS","port":443}]},
			{"namespace":"g","name":"plain","listeners":[{"name":"web","protocol":"HTTP","port":80}]},
			{"namespace":"g","name":"idle","listeners":[{"name":"web","protocol":"HTTP","port":80}]}],
		"http_routes":[{"namespace":"g","name":"r","https_redirect":true,"parents":[{"name":"redir","section_name":"web"}]},
			{"namespace":"a","name":"app","parents":[{"namespace":"g","name":"redir","section_name":"tls"},{"namespace":"g","name":"plain"}]}]}`, "k8s-network")
	want := []string{"k8s-plain-http-gateway:g/idle:web", "k8s-plain-http-gateway:g/plain:web"}
	if got := keysOf(finds, "k8s.exposure"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestOpenLoadBalancers(t *testing.T) {
	svc := func(name, rest string) string {
		return `{"namespace":"a","name":"` + name + `","type":"LoadBalancer"` + rest + `}`
	}
	raw := `{"ingresses":[],"gateways":[],"http_routes":[],"services":[` + strings.Join([]string{
		svc("bare", ""),
		svc("world", `,"source_ranges":["10.0.0.0/8","0.0.0.0/0"]`),
		svc("v6", `,"source_ranges":["::/0"]`),
		svc("narrow", `,"source_ranges":["10.0.0.0/8"]`),
		svc("annotated-narrow", `,"annotations":{"service.beta.kubernetes.io/load-balancer-source-ranges":"10.0.0.0/8"}`),
		svc("aws-internal", `,"annotations":{"service.beta.kubernetes.io/aws-load-balancer-scheme":"internal"}`),
		svc("azure-internal", `,"annotations":{"service.beta.kubernetes.io/azure-load-balancer-internal":"true"}`),
		svc("lbc-default", `,"load_balancer_class":"service.k8s.aws/nlb"`),
		svc("lbc-public", `,"load_balancer_class":"service.k8s.aws/nlb","annotations":{"service.beta.kubernetes.io/aws-load-balancer-scheme":"internet-facing"}`),
		`{"namespace":"a","name":"clusterip","type":"ClusterIP"}`,
	}, ",") + `]}`
	_, finds := evalK8s(t, raw, "k8s-network")
	want := []string{"k8s-open-loadbalancer:a/bare", "k8s-open-loadbalancer:a/lbc-public",
		"k8s-open-loadbalancer:a/v6", "k8s-open-loadbalancer:a/world"}
	if got := keysOf(finds, "k8s.exposure"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestExternallyRoutedAdminUIs(t *testing.T) {
	_, finds := evalK8s(t, `{
		"ingresses":[{"namespace":"a","name":"i","class":"nginx","tls":true,"backends":["my-grafana","db","api","grafana-exporter"]},
			{"namespace":"a","name":"private","class":"alb","annotations":{"alb.ingress.kubernetes.io/certificate-arn":"x"},"backends":["my-grafana"]}],
		"gateways":[],
		"http_routes":[{"namespace":"a","name":"r","parents":[{"name":"gw"}],"backends":[{"namespace":"b","name":"ui"}]}],
		"services":[{"namespace":"a","name":"db","images":["docker.io/dpage/pgadmin4:8.1"]},
			{"namespace":"a","name":"api","images":["registry:5000/team/api@sha256:aa"]},
			{"namespace":"b","name":"ui","images":["adminer"]},
			{"namespace":"c","name":"phpmyadmin","type":"LoadBalancer"},
			{"namespace":"c","name":"kibana","type":"ClusterIP"}]}`, "k8s-network")
	var got []string
	for _, k := range keysOf(finds, "k8s.exposure") {
		if strings.HasPrefix(k, "k8s-exposed-admin-ui:") {
			got = append(got, k)
		}
	}
	want := []string{"k8s-exposed-admin-ui:httproute:a/r:b/ui", "k8s-exposed-admin-ui:ingress:a/i:a/db",
		"k8s-exposed-admin-ui:ingress:a/i:a/my-grafana", "k8s-exposed-admin-ui:service:c/phpmyadmin:c/phpmyadmin"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestIRSAIdentity(t *testing.T) {
	_, finds := evalK8s(t, `{"workloads":[
		{"namespace":"a","name":"deployment/api","service_account_names":["api"],"run_as_non_root":true},
		{"namespace":"b","name":"deployment/api","service_account_names":["api"],"run_as_non_root":true}],
		"service_accounts":[{"namespace":"a","name":"api","role_arn":"arn:aws:iam::123456789012:role/path/ci"},
			{"namespace":"b","name":"api","role_arn":"junk"}]}`, "k8s-workloads")
	want := []string{"k8s-irsa-role:arn:aws:iam::123456789012:role/path/ci:a/deployment/api"}
	got := keysOf(finds, "k8s.identity")
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, f := range finds {
		if f.CheckID == "k8s.identity" && (f.Severity != "info" || !strings.Contains(f.Verification, "Pod Identity")) {
			t.Fatalf("%+v", f)
		}
	}
}

func TestNewK8sSectionsNeverPassWhenAbsentOrIncomplete(t *testing.T) {
	mods := []string{"k8s-workloads", "k8s-network"}
	old := `{"workloads":[],"rbac_bindings":[],"network_policies":[]}`
	checks, _ := evalK8s(t, old, mods...)
	for _, id := range []string{"k8s.admission", "k8s.identity", "k8s.exposure"} {
		assertUnproven(t, checkByID(t, checks, id))
	}
	full := `"workloads":[],"network_policies":[],"namespaces":[],"service_accounts":[],` + emptyExposure
	checks, _ = evalK8s(t, `{`+full+`}`, mods...)
	for _, c := range checks {
		if c.State != findings.Pass {
			t.Fatalf("%s = %s", c.ID, c.State)
		}
	}
	for section, id := range map[string]string{"namespaces": "k8s.admission", "service_accounts": "k8s.identity",
		"gateways": "k8s.exposure", "http_routes": "k8s.exposure", "ingresses": "k8s.exposure", "services": "k8s.exposure"} {
		checks, _ = evalK8s(t, `{"metadata":{"incomplete":["`+section+`"]},`+full+`}`, mods...)
		assertUnproven(t, checkByID(t, checks, id))
	}
}

func TestNewK8sNamesNeverReachShellCommandsUnchecked(t *testing.T) {
	evil := "x;curl"
	_, finds := evalK8s(t, `{"namespaces":[{"name":"`+evil+`"}],"gateways":[],"http_routes":[],
		"ingresses":[{"namespace":"`+evil+`","name":"`+evil+`"}],
		"services":[{"namespace":"`+evil+`","name":"`+evil+`","type":"LoadBalancer"}]}`, "k8s-workloads", "k8s-network")
	if len(finds) != 3 {
		t.Fatalf("got %d", len(finds))
	}
	for _, f := range finds {
		for _, c := range commands(f) {
			if strings.Contains(c, evil) {
				t.Errorf("command: %s", c)
			}
		}
	}
}

func TestClusterRoleCoversNewResources(t *testing.T) {
	_, y, _ := PublishedPolicies()
	for _, r := range []string{`"services"`, `"serviceaccounts"`, `"ingresses"`, `"gateways"`, `"httproutes"`} {
		if !strings.Contains(string(y), r) {
			t.Errorf("ClusterRole lacks %s", r)
		}
	}
	if err := VerifyK8sLeastPrivilege(y); err != nil {
		t.Fatal(err)
	}
}

func TestALBSchemeAbsentIsUnknownNotInternal(t *testing.T) {
	ing := func(name, ann string) string {
		return `{"namespace":"a","name":"` + name + `","class":"alb","tls":true,"backends":["grafana"],"annotations":{` + ann + `}}`
	}
	const cert = `"alb.ingress.kubernetes.io/certificate-arn":"x"`
	checks, finds := evalK8s(t, `{"gateways":[],"http_routes":[],"services":[],"ingresses":[`+strings.Join([]string{
		ing("unset", cert),
		ing("internal", cert+`,"alb.ingress.kubernetes.io/scheme":"internal"`),
		ing("public", cert+`,"alb.ingress.kubernetes.io/scheme":"internet-facing"`),
		ing("member", cert+`,"alb.ingress.kubernetes.io/group.name":"g"`),
		ing("leader", cert+`,"alb.ingress.kubernetes.io/group.name":"g","alb.ingress.kubernetes.io/scheme":"internal"`),
	}, ",")+`]}`, "k8s-network")
	want := []string{"k8s-admin-ui-unknown-scheme:ingress:a/unset:a/grafana", "k8s-exposed-admin-ui:ingress:a/public:a/grafana"}
	if got := keysOf(finds, "k8s.exposure"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if c := checkByID(t, checks, "k8s.exposure"); c.State == findings.Pass {
		t.Fatal("unknown scheme passed")
	}
}

func TestEKSAutoModeNLBIsInternalByDefault(t *testing.T) {
	_, finds := evalK8s(t, `{"ingresses":[],"gateways":[],"http_routes":[],"services":[
		{"namespace":"a","name":"auto","type":"LoadBalancer","load_balancer_class":"eks.amazonaws.com/nlb"},
		{"namespace":"a","name":"public","type":"LoadBalancer","load_balancer_class":"eks.amazonaws.com/nlb",
		 "annotations":{"service.beta.kubernetes.io/aws-load-balancer-scheme":"internet-facing"}}]}`, "k8s-network")
	want := []string{"k8s-open-loadbalancer:a/public"}
	if got := keysOf(finds, "k8s.exposure"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSSLRedirectAppliesToTheIngressGroup(t *testing.T) {
	ing := func(name, group, extra string) string {
		return `{"namespace":"a","name":"` + name + `","class":"alb","annotations":{"alb.ingress.kubernetes.io/listen-ports":"[{\"HTTP\":80},{\"HTTPS\":443}]","alb.ingress.kubernetes.io/group.name":"` + group + `"` + extra + `}}`
	}
	_, finds := evalK8s(t, `{"gateways":[],"http_routes":[],"services":[],"ingresses":[`+strings.Join([]string{
		ing("one", "g", `,"alb.ingress.kubernetes.io/ssl-redirect":"443"`), ing("two", "g", ""), ing("other", "h", ""),
	}, ",")+`]}`, "k8s-network")
	want := []string{"k8s-plain-http-ingress:a/other"}
	if got := keysOf(finds, "k8s.exposure"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestHTTPRouteBehindInternalGatewayIsNotExternal(t *testing.T) {
	route := func(name, parents string) string {
		return `{"namespace":"a","name":"` + name + `","parents":[` + parents + `],"backends":[{"namespace":"a","name":"grafana"}]}`
	}
	_, finds := evalK8s(t, `{"ingresses":[],"services":[],"gateways":[
		{"namespace":"a","name":"rilb","class":"gke-l7-rilb","listeners":[]},
		{"namespace":"a","name":"nlb","annotations":{"service.beta.kubernetes.io/aws-load-balancer-scheme":"internal"},"listeners":[]},
		{"namespace":"a","name":"edge","class":"alb","listeners":[]}],
		"http_routes":[`+strings.Join([]string{
		route("r1", `{"name":"rilb"}`), route("r2", `{"name":"nlb"}`), route("r3", `{"name":"edge"}`),
		route("r4", `{"name":"nlb"},{"name":"edge"}`), route("r5", `{"name":"missing"}`),
	}, ",")+`]}`, "k8s-network")
	want := []string{"k8s-exposed-admin-ui:httproute:a/r3:a/grafana", "k8s-exposed-admin-ui:httproute:a/r4:a/grafana",
		"k8s-exposed-admin-ui:httproute:a/r5:a/grafana"}
	if got := keysOf(finds, "k8s.exposure"); !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
