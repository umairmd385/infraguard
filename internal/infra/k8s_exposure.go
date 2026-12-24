package infra

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

type k8sNamespace struct {
	Name    string `json:"name"`
	Enforce string `json:"pod_security_enforce,omitempty"`
}

// k8sServiceAccount is listed only when it carries an IRSA role annotation.
// EKS Pod Identity associations live in the EKS API and are not seen here.
type k8sServiceAccount struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	RoleARN   string `json:"role_arn"`
}

type k8sIngress struct {
	Namespace   string            `json:"namespace"`
	Name        string            `json:"name"`
	Class       string            `json:"class,omitempty"`
	TLS         bool              `json:"tls,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Backends    []string          `json:"backends,omitempty"`
}

type k8sGateway struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Class     string `json:"class,omitempty"`
	// Annotations are the load balancer ones of the Gateway and of its
	// spec.infrastructure.
	Annotations map[string]string `json:"annotations,omitempty"`
	Listeners   []struct {
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
	} `json:"listeners"`
}

type k8sHTTPRoute struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Parents are the Gateways the route attaches to.
	Parents []struct {
		Namespace   string `json:"namespace,omitempty"`
		Name        string `json:"name"`
		SectionName string `json:"section_name,omitempty"`
		Port        int    `json:"port,omitempty"`
	} `json:"parents,omitempty"`
	// HTTPSRedirect means every rule redirects to https.
	HTTPSRedirect bool `json:"https_redirect,omitempty"`
	Backends      []struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"backends,omitempty"`
}

type k8sService struct {
	Namespace         string            `json:"namespace"`
	Name              string            `json:"name"`
	Type              string            `json:"type,omitempty"`
	LoadBalancerClass string            `json:"load_balancer_class,omitempty"`
	SourceRanges      []string          `json:"source_ranges,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	// Images are those of the pods the service selects.
	Images []string `json:"images,omitempty"`
}

// adminUIs is deliberately short: database consoles and cluster or monitoring
// consoles that should not face a network edge. A service matches by name (or
// "<release>-<name>") or by the last path element of a selected image.
var adminUIs = []string{
	"adminer", "alertmanager", "argocd-server", "cloudbeaver", "grafana",
	"kafka-ui", "kibana", "kubernetes-dashboard", "kubernetes-dashboard-web",
	"mongo-express", "opensearch-dashboards", "pgadmin", "pgadmin4", "phpmyadmin",
	"prometheus", "redis-commander", "redisinsight", "sqlpad",
}

func systemTag(namespace string) string {
	switch namespace {
	case "kube-system", "kube-public", "kube-node-lease":
		return "System add-on: "
	}
	return ""
}

// k8sFinding builds a finding of one of the checks in this file.
func k8sFinding(out *[]findings.Finding, checkID string, asset findings.Asset, in findings.Input) {
	in.CheckID, in.CheckVersion, in.Asset = checkID, "1", asset
	if in.State == "" {
		in.State = findings.Fail
	}
	if f, err := findings.New(in); err == nil {
		*out = append(*out, f)
	}
}

func admissionFindings(asset findings.Asset, snap K8sSnapshot) []findings.Finding {
	var out []findings.Finding
	for _, ns := range snap.Namespaces {
		if systemTag(ns.Name) != "" || ns.Enforce != "" && ns.Enforce != "privileged" {
			continue
		}
		key, title := "k8s-psa-missing:", " has no Pod Security Admission enforce label"
		if ns.Enforce == "privileged" {
			key, title = "k8s-psa-privileged:", " enforces only the privileged Pod Security level"
		}
		k8sFinding(&out, "k8s.admission", asset, findings.Input{
			Key: key + ns.Name, State: findings.Warning, Severity: "medium", Confidence: "medium",
			Title:  "Namespace " + ns.Name + title,
			Impact: "Privileged and host-namespace pods can be created in this namespace.",
			Verification: "Inspect the namespace's pod-security.kubernetes.io/enforce label; cluster-wide admission defaults " +
				"and policy engines are not visible to this check.",
			Remediation: findings.Remediation{
				General:          "Enforce the baseline or restricted Pod Security level, after checking existing pods with a server dry run.",
				PlatformSpecific: command("kubectl label --dry-run=server --overwrite ns "+ns.Name+" pod-security.kubernetes.io/enforce=baseline", ns.Name),
			},
		})
	}
	return out
}

var roleARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]+$`)

func identityFindings(asset findings.Asset, snap K8sSnapshot) []findings.Finding {
	roles := map[string]string{}
	for _, sa := range snap.ServiceAccounts {
		if roleARN.MatchString(sa.RoleARN) {
			roles[sa.Namespace+"/"+sa.Name] = sa.RoleARN
		}
	}
	var out []findings.Finding
	for _, w := range snap.Workloads {
		ref := w.Namespace + "/" + w.Name
		// Replicas may use several service accounts, two of them with one role.
		var arns []string
		subjects := map[string][]string{}
		for _, sa := range w.ServiceAccountNames {
			arn := roles[w.Namespace+"/"+sa]
			if arn == "" {
				continue
			}
			if subjects[arn] == nil {
				arns = append(arns, arn)
			}
			subjects[arn] = append(subjects[arn], "system:serviceaccount:"+w.Namespace+":"+sa)
		}
		for _, arn := range arns {
			// The ARN comes first so that truncation of a long key cannot cut it.
			n := len(out)
			k8sFinding(&out, "k8s.identity", asset, findings.Input{
				Key: "k8s-irsa-role:" + arn + ":" + ref, State: findings.Warning, Severity: "info", Confidence: "high",
				Title: systemTag(w.Namespace) + "Workload " + ref + " is annotated with IAM role " + arn[strings.LastIndex(arn, "/")+1:],
				Impact: "If the role's trust policy allows this ServiceAccount, code running in the workload holds the role's AWS permissions. " +
					"The trust policy is not read by this check.",
				Verification: "Inspect the eks.amazonaws.com/role-arn annotation on the workload's ServiceAccount. " +
					"EKS Pod Identity associations are not visible from the cluster API and are not listed.",
				Remediation: findings.Remediation{General: "Keep the role's policies limited to what this workload needs."},
			})
			if len(out) > n {
				out[n].ServiceAccounts = subjects[arn]
			}
		}
	}
	return out
}

func exposureFindings(asset findings.Asset, snap K8sSnapshot) []findings.Finding {
	var out []findings.Finding
	images := map[string][]string{}
	for _, s := range snap.Services {
		images[s.Namespace+"/"+s.Name] = s.Images
	}
	seen := map[string]bool{}
	isNew := func(key, namespace, service string) bool {
		return !seen[key] && isAdminUI(service, images[namespace+"/"+service])
	}
	// unknownScheme is never a pass: the route may well be public.
	unknownScheme := func(route, namespace, service string) {
		key := "k8s-admin-ui-unknown-scheme:ingress:" + route + ":" + namespace + "/" + service
		if !isNew(key, namespace, service) {
			return
		}
		seen[key] = true
		k8sFinding(&out, "k8s.exposure", asset, findings.Input{
			Key: key, State: findings.Warning, Severity: "medium", Confidence: "low",
			Title:  "Admin or database UI " + namespace + "/" + service + " may be routed externally by ingress " + route,
			Impact: "The ALB scheme is not declared on the Ingress; IngressClassParams, which is not collected, can make it internet-facing.",
			Verification: "Check spec.scheme of the IngressClassParams of this Ingress's class, and the scheme of the load balancer in AWS. " +
				"The default is internal.",
			Remediation: findings.Remediation{General: "Set alb.ingress.kubernetes.io/scheme or IngressClassParams spec.scheme explicitly, and keep the console internal."},
		})
	}
	adminUI := func(kind, route, namespace, service string) {
		key := "k8s-exposed-admin-ui:" + kind + ":" + route + ":" + namespace + "/" + service
		if !isNew(key, namespace, service) {
			return
		}
		seen[key] = true
		k8sFinding(&out, "k8s.exposure", asset, findings.Input{
			Key: key, Severity: "high", Confidence: "medium",
			Title:        "Admin or database UI " + namespace + "/" + service + " is routed externally by " + kind + " " + route,
			Impact:       "An administration console reachable from outside invites credential guessing and exploitation.",
			Verification: "Confirm from outside the network whether the route answers and requires strong authentication.",
			Remediation:  findings.Remediation{General: "Remove the external route, or put it behind a VPN or an authenticating proxy."},
		})
	}
	plain := func(key, title, namespace, resource string) {
		k8sFinding(&out, "k8s.exposure", asset, findings.Input{
			Key: key, Severity: "medium", Confidence: "medium", Title: title,
			Impact: "Credentials and session cookies can be read or altered in transit.",
			Verification: verification("Request the listener over http:// and check for a redirect to https://.",
				"kubectl get "+resource+" -n "+namespace+" -o yaml", namespace, resource),
			Remediation: findings.Remediation{General: "Serve only HTTPS, or redirect every HTTP request to HTTPS."},
		})
	}

	// An ALB IngressGroup is one load balancer: its scheme and ssl-redirect
	// apply to every member.
	groupScheme, groupRedirect := map[string]string{}, map[string]bool{}
	for _, in := range snap.Ingresses {
		if g := in.Annotations[albPrefix+"group.name"]; g != "" {
			if s := in.Annotations[albPrefix+"scheme"]; s != "" && groupScheme[g] != "internet-facing" {
				groupScheme[g] = s
			}
			if _, ok := in.Annotations[albPrefix+"ssl-redirect"]; ok {
				groupRedirect[g] = true
			}
		}
	}

	for _, in := range snap.Ingresses {
		ref := in.Namespace + "/" + in.Name
		group := in.Annotations[albPrefix+"group.name"]
		if servesPlainHTTP(in) && !(isALB(in) && groupRedirect[group]) {
			plain("k8s-plain-http-ingress:"+ref, "Ingress "+ref+" serves plain HTTP without a redirect", in.Namespace, "ingress")
		}
		scheme := in.Annotations[albPrefix+"scheme"]
		if s := groupScheme[group]; s != "" {
			scheme = s
		}
		for _, b := range in.Backends {
			switch {
			case !isALB(in) || scheme == "internet-facing":
				adminUI("ingress", ref, in.Namespace, b)
			case scheme == "":
				unknownScheme(ref, in.Namespace, b)
			}
		}
	}

	for _, gw := range snap.Gateways {
		ref := gw.Namespace + "/" + gw.Name
		for _, l := range gw.Listeners {
			if l.Protocol != "HTTP" {
				continue
			}
			attached, redirects := 0, 0
			for _, r := range snap.HTTPRoutes {
				for _, p := range r.Parents {
					ns := p.Namespace
					if ns == "" {
						ns = r.Namespace
					}
					if ns == gw.Namespace && p.Name == gw.Name &&
						(p.SectionName == "" || p.SectionName == l.Name) && (p.Port == 0 || p.Port == l.Port) {
						attached++
						if r.HTTPSRedirect {
							redirects++
						}
						break
					}
				}
			}
			if attached == 0 || redirects < attached {
				plain("k8s-plain-http-gateway:"+ref+":"+l.Name,
					"Gateway "+ref+" listener "+l.Name+" serves plain HTTP without a redirect", gw.Namespace, "gateways.gateway.networking.k8s.io")
			}
		}
	}

	internal := map[string]bool{}
	for _, gw := range snap.Gateways {
		internal[gw.Namespace+"/"+gw.Name] = slices.Contains(internalGatewayClasses, gw.Class) || internalLoadBalancer(gw.Annotations)
	}
	for _, r := range snap.HTTPRoutes {
		external := false
		for _, p := range r.Parents {
			ns := p.Namespace
			if ns == "" {
				ns = r.Namespace
			}
			external = external || !internal[ns+"/"+p.Name]
		}
		if external {
			for _, b := range r.Backends {
				adminUI("httproute", r.Namespace+"/"+r.Name, b.Namespace, b.Name)
			}
		}
	}

	for _, s := range snap.Services {
		if s.Type != "LoadBalancer" || !openToWorld(s) {
			continue
		}
		ref := s.Namespace + "/" + s.Name
		k8sFinding(&out, "k8s.exposure", asset, findings.Input{
			Key: "k8s-open-loadbalancer:" + ref, Severity: "high", Confidence: "medium",
			Title:  systemTag(s.Namespace) + "LoadBalancer service " + ref + " is open to 0.0.0.0/0",
			Impact: "Every port of the service is offered to the Internet.",
			Verification: verification("Check the service's source ranges and the cloud load balancer's scheme and firewall.",
				"kubectl get svc -n "+s.Namespace+" "+s.Name+" -o yaml", s.Namespace, s.Name),
			Remediation: findings.Remediation{General: "Set spec.loadBalancerSourceRanges, or make the load balancer internal."},
		})
		adminUI("service", ref, s.Namespace, s.Name)
	}
	return out
}

func isAdminUI(service string, images []string) bool {
	for _, ui := range adminUIs {
		if service == ui || strings.HasSuffix(service, "-"+ui) {
			return true
		}
		for _, image := range images {
			name, _, _ := strings.Cut(image, "@")
			name = name[strings.LastIndex(name, "/")+1:]
			name, _, _ = strings.Cut(name, ":")
			if name == ui {
				return true
			}
		}
	}
	return false
}

const albPrefix, nginxPrefix = "alb.ingress.kubernetes.io/", "nginx.ingress.kubernetes.io/"

func hasAnnotationPrefix(a map[string]string, prefix string) bool {
	for k := range a {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func isALB(in k8sIngress) bool {
	return in.Class == "alb" || in.Annotations["kubernetes.io/ingress.class"] == "alb" || hasAnnotationPrefix(in.Annotations, albPrefix)
}

// servesPlainHTTP judges what the Ingress itself declares. A redirect set in
// the controller's own configuration is not visible.
func servesPlainHTTP(in k8sIngress) bool {
	a := in.Annotations
	switch {
	case a["kubernetes.io/ingress.allow-http"] == "false":
		return false
	case a["traefik.ingress.kubernetes.io/router.entrypoints"] == "websecure":
		return false
	case isALB(in):
		ports, set := a[albPrefix+"listen-ports"]
		if !set {
			// Without listen-ports a certificate means an HTTPS listener only.
			return a[albPrefix+"certificate-arn"] == "" && !in.TLS
		}
		_, redirect := a[albPrefix+"ssl-redirect"]
		return strings.Contains(ports, `"HTTP"`) && !redirect && !strings.Contains(a[albPrefix+"actions.ssl-redirect"], "redirect")
	case strings.Contains(in.Class+a["kubernetes.io/ingress.class"], "nginx") || hasAnnotationPrefix(a, nginxPrefix):
		if forced, _ := strconv.ParseBool(a[nginxPrefix+"force-ssl-redirect"]); forced {
			return false
		}
		return !in.TLS || a[nginxPrefix+"ssl-redirect"] == "false"
	}
	return true
}

// internalGatewayClasses never face the Internet.
var internalGatewayClasses = []string{
	"amazon-vpc-lattice", "gke-l7-cross-regional-internal-managed",
	"gke-l7-regional-internal-managed", "gke-l7-rilb",
}

const awsLB = "service.beta.kubernetes.io/aws-load-balancer-"

// internalLoadBalancer reports whether annotations ask for an internal one.
func internalLoadBalancer(a map[string]string) bool {
	return a[awsLB+"scheme"] == "internal" ||
		a[awsLB+"internal"] != "" && a[awsLB+"internal"] != "false" ||
		a["service.beta.kubernetes.io/azure-load-balancer-internal"] == "true" ||
		strings.EqualFold(a["networking.gke.io/load-balancer-type"], "internal") ||
		strings.EqualFold(a["cloud.google.com/load-balancer-type"], "internal")
}

func openToWorld(s k8sService) bool {
	a := s.Annotations
	// The AWS Load Balancer Controller and EKS Auto Mode create internal load
	// balancers by default.
	controller := s.LoadBalancerClass == "service.k8s.aws/nlb" || s.LoadBalancerClass == "eks.amazonaws.com/nlb" ||
		a[awsLB+"type"] == "external" || a[awsLB+"type"] == "nlb-ip"
	if internalLoadBalancer(a) || controller && a[awsLB+"scheme"] != "internet-facing" {
		return false
	}
	ranges := s.SourceRanges
	if len(ranges) == 0 {
		if v := a["service.beta.kubernetes.io/load-balancer-source-ranges"]; v != "" {
			ranges = strings.Split(v, ",")
		}
	}
	return len(ranges) == 0 || slices.ContainsFunc(ranges, func(r string) bool {
		r = strings.TrimSpace(r)
		return r == "0.0.0.0/0" || r == "::/0"
	})
}
