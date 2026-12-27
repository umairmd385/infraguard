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
	// Ports are the service ports and numbered target ports.
	Ports []int `json:"ports,omitempty"`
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
	for i, ns := range snap.Namespaces {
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
			Evidence: snap.src.item(at("/namespaces", i), map[string]string{"name": ns.Name, "pod_security_enforce": ns.Enforce}),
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
	roles := map[string]int{} // position in snap.ServiceAccounts
	for i, sa := range snap.ServiceAccounts {
		if roleARN.MatchString(sa.RoleARN) {
			roles[sa.Namespace+"/"+sa.Name] = i
		}
	}
	var out []findings.Finding
	for i, w := range snap.Workloads {
		name := w.Namespace + "/" + w.Name
		// Replicas may use several service accounts, two of them with one role.
		var arns []string
		subjects := map[string][]string{}
		accounts, listed := map[string][]int{}, map[int]bool{}
		for _, sa := range w.ServiceAccountNames {
			j, ok := roles[w.Namespace+"/"+sa]
			if !ok {
				continue
			}
			arn := snap.ServiceAccounts[j].RoleARN
			if subjects[arn] == nil {
				arns = append(arns, arn)
			}
			subjects[arn] = append(subjects[arn], "system:serviceaccount:"+w.Namespace+":"+sa)
			if !listed[j] {
				accounts[arn], listed[j] = append(accounts[arn], j), true
			}
		}
		for _, arn := range arns {
			refs := []ref{snap.workload(i, map[string]string{"service_account_names": snap.accountNames(i)})}
			for _, j := range firstOthers(refs[0], accounts[arn]) {
				sa := snap.ServiceAccounts[j]
				refs = append(refs, ref{pointer: at("/service_accounts", j), fields: map[string]string{"namespace": sa.Namespace, "name": sa.Name, "role_arn": sa.RoleARN}})
			}
			// The ARN comes first so that truncation of a long key cannot cut it.
			n := len(out)
			k8sFinding(&out, "k8s.identity", asset, findings.Input{
				Key: "k8s-irsa-role:" + arn + ":" + name, State: findings.Warning, Severity: "info", Confidence: "high",
				Title: systemTag(w.Namespace) + "Workload " + name + " is annotated with IAM role " + arn[strings.LastIndex(arn, "/")+1:],
				Impact: "If the role's trust policy allows this ServiceAccount, code running in the workload holds the role's AWS permissions. " +
					"The trust policy is not read by this check.",
				Verification: "Inspect the eks.amazonaws.com/role-arn annotation on the workload's ServiceAccount. " +
					"EKS Pod Identity associations are not visible from the cluster API and are not listed.",
				Evidence:    snap.src.items(refs...),
				Remediation: findings.Remediation{General: "Keep the role's policies limited to what this workload needs."},
			})
			if len(out) > n {
				out[n].ServiceAccounts = subjects[arn]
			}
		}
	}
	return out
}

// firstOthers is as many of the other items a finding rests on as fit beside
// main, which then carries their count.
func firstOthers(main ref, others []int) []int {
	if len(others) < maxItems {
		return others
	}
	main.fields["count"] = strconv.Itoa(len(others))
	return others[:maxItems-1]
}

func exposureFindings(asset findings.Asset, snap K8sSnapshot) []findings.Finding {
	var out []findings.Finding
	services := map[string]int{} // position in snap.Services
	for i, s := range snap.Services {
		services[s.Namespace+"/"+s.Name] = i
	}
	seen := map[string]bool{}
	isNew := func(key, namespace, service string) bool {
		if seen[key] {
			return false
		}
		if isAdminUI(service, nil) {
			return true
		}
		i, ok := services[namespace+"/"+service]
		return ok && isAdminUI(service, snap.Services[i].Images)
	}
	// uiEvidence is the route's, and the service where its image was what matched.
	uiEvidence := func(namespace, service string, route []ref) []findings.Evidence {
		if !isAdminUI(service, nil) {
			i := services[namespace+"/"+service]
			pointer := at("/services", i)
			images := snap.src.list(pointer+"/images", func() string { return strings.Join(snap.Services[i].Images, ",") })
			route = append(slices.Clone(route), ref{pointer: pointer, fields: map[string]string{"namespace": namespace, "name": service, "images": images}})
		}
		return snap.src.items(route...)
	}
	// unknownScheme is never a pass: the route may well be public.
	unknownScheme := func(route, namespace, service string, on ...ref) {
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
			Evidence:    uiEvidence(namespace, service, on),
			Remediation: findings.Remediation{General: "Set alb.ingress.kubernetes.io/scheme or IngressClassParams spec.scheme explicitly, and keep the console internal."},
		})
	}
	adminUI := func(kind, route, namespace, service string, on ...ref) {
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
			Evidence:     uiEvidence(namespace, service, on),
			Remediation:  findings.Remediation{General: "Remove the external route, or put it behind a VPN or an authenticating proxy."},
		})
	}
	plain := func(key, title, namespace, resource string, on ...ref) {
		k8sFinding(&out, "k8s.exposure", asset, findings.Input{
			Key: key, Severity: "medium", Confidence: "medium", Title: title,
			Impact: "Credentials and session cookies can be read or altered in transit.",
			Verification: verification("Request the listener over http:// and check for a redirect to https://.",
				"kubectl get "+resource+" -n "+namespace+" -o yaml", namespace, resource),
			Evidence:    snap.src.items(on...),
			Remediation: findings.Remediation{General: "Serve only HTTPS, or redirect every HTTP request to HTTPS."},
		})
	}

	// An ALB IngressGroup is one load balancer: its scheme and ssl-redirect
	// apply to every member.
	groupScheme, groupRedirect := map[string]string{}, map[string]bool{}
	schemeFrom := map[string]int{} // the member, by position in snap.Ingresses
	for i, in := range snap.Ingresses {
		if g := in.Annotations[albPrefix+"group.name"]; g != "" {
			if s := in.Annotations[albPrefix+"scheme"]; s != "" && groupScheme[g] != "internet-facing" {
				groupScheme[g], schemeFrom[g] = s, i
			}
			if _, ok := in.Annotations[albPrefix+"ssl-redirect"]; ok {
				groupRedirect[g] = true
			}
		}
	}

	for i, in := range snap.Ingresses {
		name := in.Namespace + "/" + in.Name
		group := in.Annotations[albPrefix+"group.name"]
		if servesPlainHTTP(in) && !(isALB(in) && groupRedirect[group]) {
			plain("k8s-plain-http-ingress:"+name, "Ingress "+name+" serves plain HTTP without a redirect", in.Namespace, "ingress",
				ref{pointer: at("/ingresses", i), fields: plainHTTPFields(in)})
		}
		scheme := in.Annotations[albPrefix+"scheme"]
		on := []ref{{pointer: at("/ingresses", i), fields: annotated(map[string]string{
			"namespace": in.Namespace, "name": in.Name, "class": in.Class, "backends": strings.Join(in.Backends, ","),
		}, in.Annotations, "kubernetes.io/ingress.class", albPrefix+"group.name", albPrefix+"scheme")}}
		if hasAnnotationPrefix(in.Annotations, albPrefix) {
			on[0].fields["annotation.alb"] = "true"
		}
		if s := groupScheme[group]; s != "" && s != scheme {
			scheme = s
			member := snap.Ingresses[schemeFrom[group]]
			on = append(on, ref{pointer: at("/ingresses", schemeFrom[group]), fields: annotated(map[string]string{
				"namespace": member.Namespace, "name": member.Name,
			}, member.Annotations, albPrefix+"group.name", albPrefix+"scheme")})
		}
		for _, b := range in.Backends {
			switch {
			case !isALB(in) || scheme == "internet-facing":
				adminUI("ingress", name, in.Namespace, b, on...)
			case scheme == "":
				unknownScheme(name, in.Namespace, b, on...)
			}
		}
	}

	routeItem := func(j int, fields map[string]string) ref {
		r := snap.HTTPRoutes[j]
		pointer := at("/http_routes", j)
		fields["namespace"], fields["name"] = r.Namespace, r.Name
		fields["parents"] = snap.src.list(pointer+"/parents", func() string {
			parents := make([]string, len(r.Parents))
			for i, p := range r.Parents {
				parents[i] = objectName(p.Namespace, p.Name, p.SectionName, p.Port)
			}
			return strings.Join(parents, ",")
		})
		return ref{pointer: pointer, fields: fields}
	}
	for i, gw := range snap.Gateways {
		name := gw.Namespace + "/" + gw.Name
		for _, l := range gw.Listeners {
			if l.Protocol != "HTTP" {
				continue
			}
			attached := 0
			var lacking []int // the attached routes without a redirect
			for j, r := range snap.HTTPRoutes {
				for _, p := range r.Parents {
					ns := p.Namespace
					if ns == "" {
						ns = r.Namespace
					}
					if ns == gw.Namespace && p.Name == gw.Name &&
						(p.SectionName == "" || p.SectionName == l.Name) && (p.Port == 0 || p.Port == l.Port) {
						attached++
						if !r.HTTPSRedirect {
							lacking = append(lacking, j)
						}
						break
					}
				}
			}
			if attached == 0 || len(lacking) > 0 {
				on := []ref{{pointer: at("/gateways", i), fields: map[string]string{
					"namespace": gw.Namespace, "name": gw.Name, "listeners": snap.src.list(at("/gateways", i)+"/listeners", func() string { return joinListeners(gw) })}}}
				for _, j := range firstOthers(on[0], lacking) {
					on = append(on, routeItem(j, map[string]string{"https_redirect": "false"}))
				}
				plain("k8s-plain-http-gateway:"+name+":"+l.Name,
					"Gateway "+name+" listener "+l.Name+" serves plain HTTP without a redirect", gw.Namespace, "gateways.gateway.networking.k8s.io", on...)
			}
		}
	}

	internal := map[string]bool{}
	gateways := map[string]int{} // position in snap.Gateways
	for i, gw := range snap.Gateways {
		gateways[gw.Namespace+"/"+gw.Name] = i
		internal[gw.Namespace+"/"+gw.Name] = slices.Contains(internalGatewayClasses, gw.Class) || internalLoadBalancer(gw.Annotations)
	}
	for j, r := range snap.HTTPRoutes {
		external := false
		var on []ref // the first gateway listed that is not internal
		for _, p := range r.Parents {
			ns := p.Namespace
			if ns == "" {
				ns = r.Namespace
			}
			if internal[ns+"/"+p.Name] {
				continue
			}
			external = true
			if i, ok := gateways[ns+"/"+p.Name]; ok && on == nil {
				gw := snap.Gateways[i]
				on = []ref{{pointer: at("/gateways", i), fields: annotated(map[string]string{
					"namespace": gw.Namespace, "name": gw.Name, "class": gw.Class,
				}, gw.Annotations, internalAnnotations...)}}
			}
		}
		if external {
			backends := make([]string, len(r.Backends))
			for i, b := range r.Backends {
				backends[i] = objectName(b.Namespace, b.Name, "", 0)
			}
			on = append([]ref{routeItem(j, map[string]string{"backends": strings.Join(backends, ",")})}, on...)
			for _, b := range r.Backends {
				adminUI("httproute", r.Namespace+"/"+r.Name, b.Namespace, b.Name, on...)
			}
		}
	}

	for i, s := range snap.Services {
		if s.Type != "LoadBalancer" || !openToWorld(s) {
			continue
		}
		name := s.Namespace + "/" + s.Name
		on := ref{pointer: at("/services", i), fields: annotated(annotated(map[string]string{
			"namespace": s.Namespace, "name": s.Name, "type": s.Type, "load_balancer_class": s.LoadBalancerClass,
			"source_ranges": strings.Join(s.SourceRanges, ","),
		}, s.Annotations, internalAnnotations...), s.Annotations, awsLB+"type", sourceRangesAnnotation)}
		k8sFinding(&out, "k8s.exposure", asset, findings.Input{
			Key: "k8s-open-loadbalancer:" + name, Severity: "high", Confidence: "medium",
			Title:  systemTag(s.Namespace) + "LoadBalancer service " + name + " is open to 0.0.0.0/0",
			Impact: "Every port of the service is offered to the Internet.",
			Verification: verification("Check the service's source ranges and the cloud load balancer's scheme and firewall.",
				"kubectl get svc -n "+s.Namespace+" "+s.Name+" -o yaml", s.Namespace, s.Name),
			Evidence:    snap.src.items(on),
			Remediation: findings.Remediation{General: "Set spec.loadBalancerSourceRanges, or make the load balancer internal."},
		})
		adminUI("service", name, s.Namespace, s.Name, on)
	}
	internalAdminFindings(&out, asset, snap)
	return out
}

// internalAdminFindings lists the admin tools and data stores any pod may
// reach: they need no external route to be used by whoever takes over one pod.
func internalAdminFindings(out *[]findings.Finding, asset findings.Asset, snap K8sSnapshot) {
	for i, s := range snap.Services {
		tool := internalAdminTool(s)
		if tool == "" {
			continue
		}
		name := s.Namespace + "/" + s.Name
		ports := snap.src.list(at("/services", i)+"/ports", func() string { return joinPorts(s.Ports) })
		images := snap.src.list(at("/services", i)+"/images", func() string { return strings.Join(s.Images, ",") })
		k8sFinding(out, "k8s.exposure", asset, findings.Input{
			Key: "k8s-internal-admin:" + name, State: findings.Warning, Severity: "medium", Confidence: "medium",
			Title:  systemTag(s.Namespace) + tool + " service " + name + " is offered inside the cluster",
			Impact: "A compromised pod can try to use it directly, and it gives control of the data or the gateway behind it.",
			Verification: "From a pod of another application, check that the port does not answer or demands a strong credential. " +
				"Authentication and enforced NetworkPolicy are not read by this check.",
			Evidence: snap.src.items(ref{pointer: at("/services", i), fields: map[string]string{
				"namespace": s.Namespace, "name": s.Name, "type": s.Type, "ports": ports, "images": images,
			}}),
			Remediation: findings.Remediation{General: "Remove it if unused; otherwise require authentication and let only its clients reach it."},
		})
	}
}

// internalAdminTool names the tool a service offers, or "". Kong images are
// often renamed, so its admin API is told by port, with "kong" in the service
// or image name.
func internalAdminTool(s k8sService) string {
	for _, t := range []struct {
		tool  string
		names []string
	}{
		{"Redis", []string{"redis", "redis-stack", "redis-stack-server"}},
		{"pgAdmin", []string{"pgadmin", "pgadmin4"}},
		{"RedisInsight", []string{"redisinsight"}},
	} {
		if matchesTool(t.names, s.Name, s.Images) {
			return t.tool
		}
	}
	if !slices.Contains(s.Ports, 8001) && !slices.Contains(s.Ports, 8444) {
		return ""
	}
	if strings.Contains(s.Name, "kong") || slices.ContainsFunc(s.Images, func(image string) bool {
		return strings.Contains(imageName(image), "kong")
	}) {
		return "Kong admin API"
	}
	return ""
}

// joinListeners writes each listener as protocol:port:name.
func joinListeners(gw k8sGateway) string {
	out := make([]string, len(gw.Listeners))
	for i, l := range gw.Listeners {
		out[i] = l.Protocol + ":" + strconv.Itoa(l.Port) + ":" + l.Name
	}
	return strings.Join(out, ",")
}

func isAdminUI(service string, images []string) bool {
	return matchesTool(adminUIs, service, images)
}

// matchesTool reports a service named (or "<release>-" named) as one of tools,
// or selecting an image of that name.
func matchesTool(tools []string, service string, images []string) bool {
	for _, tool := range tools {
		if service == tool || strings.HasSuffix(service, "-"+tool) {
			return true
		}
		if slices.ContainsFunc(images, func(image string) bool { return imageName(image) == tool }) {
			return true
		}
	}
	return false
}

// imageName is the last path element of an image, without tag or digest.
func imageName(image string) string {
	name, _, _ := strings.Cut(image, "@")
	name = name[strings.LastIndex(name, "/")+1:]
	name, _, _ = strings.Cut(name, ":")
	return name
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

// plainHTTPFields are the fields servesPlainHTTP reads.
func plainHTTPFields(in k8sIngress) map[string]string {
	fields := annotated(map[string]string{
		"namespace": in.Namespace, "name": in.Name, "class": in.Class, "tls": strconv.FormatBool(in.TLS),
	}, in.Annotations, "kubernetes.io/ingress.allow-http", "kubernetes.io/ingress.class",
		"traefik.ingress.kubernetes.io/router.entrypoints", albPrefix+"actions.ssl-redirect", albPrefix+"certificate-arn",
		albPrefix+"group.name", albPrefix+"listen-ports", albPrefix+"scheme", albPrefix+"ssl-redirect",
		nginxPrefix+"force-ssl-redirect", nginxPrefix+"ssl-redirect")
	if hasAnnotationPrefix(in.Annotations, albPrefix) {
		fields["annotation.alb"] = "true"
	}
	if hasAnnotationPrefix(in.Annotations, nginxPrefix) {
		fields["annotation.nginx"] = "true"
	}
	return fields
}

// internalGatewayClasses never face the Internet.
var internalGatewayClasses = []string{
	"amazon-vpc-lattice", "gke-l7-cross-regional-internal-managed",
	"gke-l7-regional-internal-managed", "gke-l7-rilb",
}

const awsLB = "service.beta.kubernetes.io/aws-load-balancer-"

const sourceRangesAnnotation = "service.beta.kubernetes.io/load-balancer-source-ranges"

// internalAnnotations are those internalLoadBalancer reads.
var internalAnnotations = []string{
	awsLB + "scheme", awsLB + "internal", "service.beta.kubernetes.io/azure-load-balancer-internal",
	"networking.gke.io/load-balancer-type", "cloud.google.com/load-balancer-type",
}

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
		if v := a[sourceRangesAnnotation]; v != "" {
			ranges = strings.Split(v, ",")
		}
	}
	return len(ranges) == 0 || slices.ContainsFunc(ranges, func(r string) bool {
		r = strings.TrimSpace(r)
		return r == "0.0.0.0/0" || r == "::/0"
	})
}
