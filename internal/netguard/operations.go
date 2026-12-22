package netguard

import (
	"slices"
	"strings"
)

func isDNS(op string) bool { return strings.HasPrefix(op, "dns:") }

// permitted is the capability matrix: which operations a module may perform on
// an asset. Derived names are for queries only.
func permitted(module, asset string, selectors, providers, parents []string) func(string) bool {
	return func(op string) bool {
		if module == "discovery" {
			if prov, ok := strings.CutPrefix(op, "provider:"); ok {
				return slices.Contains(providers, prov)
			}
			if prov, ok := strings.CutPrefix(op, "sandbox:"); ok {
				return slices.Contains(providers, prov)
			}
			return false
		}
		if module == "repo-secrets" {
			return op == "sandbox:offline"
		}
		if strings.HasPrefix(module, "aws-") || strings.HasPrefix(module, "k8s-") ||
			module == "docker-daemon" || strings.HasPrefix(module, "host-") {
			return op == "snapshot:offline"
		}
		if module == "port-scan" || module == "service-detection" || module == "vuln-check" || module == "web-passive" {
			switch op {
			case "active:egress", "control:verify":
				return true
			}
			if rest, ok := strings.CutPrefix(op, "dns:"); ok {
				name, typ, _ := strings.Cut(rest, ":")
				return (name == asset && (typ == "A" || typ == "AAAA")) || (name == "_infraguard."+asset && typ == "TXT")
			}
			return false
		}
		if rest, ok := strings.CutPrefix(op, "dns:"); ok {
			name, typ, _ := strings.Cut(rest, ":")
			switch module {
			case "dns":
				if typ == "CAA" && strings.HasSuffix(asset, "."+name) {
					return true // CAA parents
				}
				return name == asset && slices.Contains([]string{"A", "AAAA", "CNAME", "NS", "SOA", "CAA", "DS", "DNSKEY"}, typ)
			case "email":
				derived := name == "_dmarc."+asset || slices.ContainsFunc(selectors, func(s string) bool {
					return name == strings.ToLower(s)+"._domainkey."+asset
				})
				inherited := slices.ContainsFunc(parents, func(p string) bool { return name == "_dmarc."+p })
				return name == asset && (typ == "MX" || typ == "TXT") || (derived || inherited) && typ == "TXT"
			case "tls", "http":
				return name == asset && (typ == "A" || typ == "AAAA")
			}
			return false
		}
		switch op {
		case "tcp:443", "tls":
			return module == "tls" || module == "http"
		case "http:GET":
			return module == "http"
		}
		return false
	}
}
