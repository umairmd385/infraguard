package kubecollect

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/netguard"
)

var certificateARN = regexp.MustCompile(`^arn:aws(-us-gov|-cn)?:acm:[a-z0-9-]+:[0-9]{12}:certificate/[a-fA-F0-9-]{36}$`)
var qualifiedClass = regexp.MustCompile(`^[a-z0-9.-]{1,253}/[a-z0-9.-]{1,63}$`)

type networkPolicy struct {
	Metadata metadata `json:"metadata"`
	Spec     struct {
		Selector *struct {
			Labels      map[string]string `json:"matchLabels"`
			Expressions []json.RawMessage `json:"matchExpressions"`
		} `json:"podSelector"`
		Types   []string          `json:"policyTypes"`
		Ingress []json.RawMessage `json:"ingress"`
		Egress  []json.RawMessage `json:"egress"`
	} `json:"spec"`
}
type service struct {
	Metadata metadata `json:"metadata"`
	Spec     struct {
		Type   string   `json:"type"`
		Class  string   `json:"loadBalancerClass"`
		Ranges []string `json:"loadBalancerSourceRanges"`
		Ports  []struct {
			Port   int             `json:"port"`
			Target json.RawMessage `json:"targetPort"`
		} `json:"ports"`
	} `json:"spec"`
}
type ingress struct {
	Metadata metadata `json:"metadata"`
	Spec     struct {
		Class   string            `json:"ingressClassName"`
		TLS     []json.RawMessage `json:"tls"`
		Default struct {
			Service struct {
				Name string `json:"name"`
			} `json:"service"`
		} `json:"defaultBackend"`
		Rules []struct {
			HTTP struct {
				Paths []struct {
					Backend struct {
						Service struct {
							Name string `json:"name"`
						} `json:"service"`
					} `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

// postureAnnotations keeps only the small set of values used by exposure
// checks. Arbitrary annotations can contain credentials and are discarded.
func postureAnnotations(input map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range input {
		allowed := false
		switch k {
		case "service.beta.kubernetes.io/aws-load-balancer-scheme":
			allowed = v == "internal" || v == "internet-facing"
		case "service.beta.kubernetes.io/aws-load-balancer-internal",
			"service.beta.kubernetes.io/azure-load-balancer-internal",
			"kubernetes.io/ingress.allow-http",
			"nginx.ingress.kubernetes.io/force-ssl-redirect",
			"nginx.ingress.kubernetes.io/ssl-redirect":
			allowed = v == "true" || v == "false"
		case "service.beta.kubernetes.io/aws-load-balancer-type":
			allowed = v == "external" || v == "nlb-ip" || v == "nlb" || v == "classic"
		case "networking.gke.io/load-balancer-type", "cloud.google.com/load-balancer-type":
			allowed = strings.EqualFold(v, "internal") || strings.EqualFold(v, "external")
		case "kubernetes.io/ingress.class":
			allowed = objectName.MatchString(v)
		case "traefik.ingress.kubernetes.io/router.entrypoints":
			allowed = v == "web" || v == "websecure" || v == "web,websecure"
		case "alb.ingress.kubernetes.io/group.name":
			allowed = objectName.MatchString(v)
		case "alb.ingress.kubernetes.io/scheme":
			allowed = v == "internal" || v == "internet-facing"
		case "alb.ingress.kubernetes.io/ssl-redirect":
			n, err := strconv.Atoi(v)
			allowed = err == nil && n > 0 && n <= 65535
		case "alb.ingress.kubernetes.io/certificate-arn":
			allowed = certificateARN.MatchString(v)
		case "service.beta.kubernetes.io/load-balancer-source-ranges":
			allowed = len(v) <= 2048
			for _, r := range strings.Split(v, ",") {
				if _, err := netip.ParsePrefix(strings.TrimSpace(r)); err != nil {
					allowed = false
				}
			}
		case "alb.ingress.kubernetes.io/listen-ports":
			var ports []map[string]int
			allowed = len(v) <= 512 && json.Unmarshal([]byte(v), &ports) == nil && len(ports) > 0
			for _, p := range ports {
				for protocol, port := range p {
					if protocol != "HTTP" && protocol != "HTTPS" || port < 1 || port > 65535 {
						allowed = false
					}
				}
			}
		}
		if allowed {
			out[k] = v
		}
	}
	return out
}

func collectNetwork(get func(netguard.ClusterRead) func(string, any) error, namespaces json.RawMessage) (map[string]any, []string) {
	sections := map[string]any{}
	missing := []string{}
	var ns []struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(namespaces, &ns) != nil {
		return sections, []string{"network_policies"}
	}
	type posture struct {
		Namespace string `json:"namespace"`
		Count     int    `json:"policy_count"`
		Ingress   bool   `json:"default_deny_ingress"`
		Egress    bool   `json:"default_deny_egress"`
	}
	policies, err := pages(get(netguard.ClusterNetworkPolicies), list[networkPolicy]{})
	if err != nil {
		missing = append(missing, "network_policies")
	} else {
		byNS := map[string]*posture{}
		openIngress, openEgress := map[string]bool{}, map[string]bool{}
		for _, n := range ns {
			byNS[n.Name] = &posture{Namespace: n.Name}
		}
		for _, p := range policies {
			n := byNS[p.Metadata.Namespace]
			if n == nil || p.Spec.Selector == nil {
				missing = append(missing, "network_policies")
				continue
			}
			n.Count++
			all := len(p.Spec.Selector.Labels) == 0 && len(p.Spec.Selector.Expressions) == 0
			ingress, egress := slices.Contains(p.Spec.Types, "Ingress"), slices.Contains(p.Spec.Types, "Egress")
			if len(p.Spec.Types) == 0 {
				ingress = true
				egress = len(p.Spec.Egress) > 0
			}
			n.Ingress = n.Ingress || all && ingress && len(p.Spec.Ingress) == 0
			n.Egress = n.Egress || all && egress && len(p.Spec.Egress) == 0
			allowsAll := func(rules []json.RawMessage, peer string) bool {
				for _, raw := range rules {
					var rule map[string]json.RawMessage
					if json.Unmarshal(raw, &rule) != nil {
						continue
					}
					var peers, ports []json.RawMessage
					if v := rule[peer]; v != nil && json.Unmarshal(v, &peers) != nil {
						continue
					}
					if v := rule["ports"]; v != nil && json.Unmarshal(v, &ports) != nil {
						continue
					}
					if len(peers) == 0 && len(ports) == 0 {
						return true
					}
				}
				return false
			}
			openIngress[p.Metadata.Namespace] = openIngress[p.Metadata.Namespace] || ingress && allowsAll(p.Spec.Ingress, "from")
			openEgress[p.Metadata.Namespace] = openEgress[p.Metadata.Namespace] || egress && allowsAll(p.Spec.Egress, "to")
		}
		out := []posture{}
		for _, n := range ns {
			byNS[n.Name].Ingress = byNS[n.Name].Ingress && !openIngress[n.Name]
			byNS[n.Name].Egress = byNS[n.Name].Egress && !openEgress[n.Name]
			out = append(out, *byNS[n.Name])
		}
		sections["network_policies"] = out
	}
	services, err := pages(get(netguard.ClusterServices), list[service]{})
	if err != nil {
		missing = append(missing, "services")
	} else {
		out := []map[string]any{}
		for _, s := range services {
			m := s.Metadata
			if !objectName.MatchString(m.Name) || !objectName.MatchString(m.Namespace) {
				missing = append(missing, "services")
				continue
			}
			if s.Spec.Type != "" && s.Spec.Type != "ClusterIP" && s.Spec.Type != "NodePort" && s.Spec.Type != "LoadBalancer" && s.Spec.Type != "ExternalName" ||
				s.Spec.Class != "" && !qualifiedClass.MatchString(s.Spec.Class) {
				missing = append(missing, "services")
				continue
			}
			for _, r := range s.Spec.Ranges {
				if _, err := netip.ParsePrefix(r); err != nil {
					missing = append(missing, "services")
					s.Spec.Ranges = nil
					break
				}
			}
			ports := []int{}
			for _, p := range s.Spec.Ports {
				if p.Port > 0 && p.Port <= 65535 {
					ports = append(ports, p.Port)
				}
				var target int
				if json.Unmarshal(p.Target, &target) == nil && target > 0 && target <= 65535 {
					ports = append(ports, target)
				}
			}
			slices.Sort(ports)
			out = append(out, map[string]any{"namespace": m.Namespace, "name": m.Name, "type": s.Spec.Type, "load_balancer_class": s.Spec.Class, "source_ranges": s.Spec.Ranges, "ports": slices.Compact(ports), "annotations": postureAnnotations(m.Annotations)})
		}
		sections["services"] = out
	}
	ingresses, err := pages(get(netguard.ClusterIngresses), list[ingress]{})
	if err != nil {
		missing = append(missing, "ingresses")
	} else {
		out := []map[string]any{}
		for _, in := range ingresses {
			m := in.Metadata
			if !objectName.MatchString(m.Name) || !objectName.MatchString(m.Namespace) {
				missing = append(missing, "ingresses")
				continue
			}
			if in.Spec.Class != "" && !objectName.MatchString(in.Spec.Class) {
				missing = append(missing, "ingresses")
				continue
			}
			backends := []string{}
			if objectName.MatchString(in.Spec.Default.Service.Name) {
				backends = append(backends, in.Spec.Default.Service.Name)
			}
			for _, r := range in.Spec.Rules {
				for _, p := range r.HTTP.Paths {
					if objectName.MatchString(p.Backend.Service.Name) {
						backends = append(backends, p.Backend.Service.Name)
					}
				}
			}
			slices.Sort(backends)
			out = append(out, map[string]any{"namespace": m.Namespace, "name": m.Name, "class": in.Spec.Class, "tls": len(in.Spec.TLS) > 0, "backends": slices.Compact(backends), "annotations": postureAnnotations(m.Annotations)})
		}
		sections["ingresses"] = out
	}
	return sections, missing
}
