package cli

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	checkdns "github.com/umairmd385/infraguard/internal/checks/dns"
	checkemail "github.com/umairmd385/infraguard/internal/checks/email"
	checkhttp "github.com/umairmd385/infraguard/internal/checks/http"
	checktls "github.com/umairmd385/infraguard/internal/checks/tls"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
	"github.com/umairmd385/infraguard/internal/planner"
)

// guardClient is the narrow capability interface passed from registerChecks to
// wired native checks (excluding all privileged Guard control methods).
type guardClient interface {
	Query(ctx context.Context, h netguard.Handle, name, typ string) (netguard.Answer, error)
	Resolve(ctx context.Context, h netguard.Handle) (netguard.Resolution, error)
	Handshake(ctx context.Context, h netguard.Handle, addr netip.Addr) (netguard.TLSInfo, error)
	HandshakeAt(ctx context.Context, h netguard.Handle, addr netip.Addr, version uint16) (netguard.Probe, error)
	Get(ctx context.Context, h netguard.Handle, addr netip.Addr) (netguard.Response, error)
}

func registerChecks(guard *netguard.Guard, selectors map[string][]string, domains ...string) (engine.Registry, error) {
	return registerChecksWith(guard, selectors, domains...)
}

func registerChecksWith(client guardClient, selectors map[string][]string, domains ...string) (engine.Registry, error) {
	return engine.NewRegistry(
		engine.Registration{ID: "dns.resolution", Check: checkdns.NewResolution(client)},
		engine.Registration{ID: "dns.zone", Check: checkdns.NewZone(client)},
		engine.Registration{ID: "dns.caa", Check: checkdns.NewCAA(client)},
		engine.Registration{ID: "dns.dnssec", Check: checkdns.NewDNSSEC(client)},
		engine.Registration{ID: "email.mx", Check: checkemail.NewMX(client)},
		engine.Registration{ID: "email.spf", Check: checkemail.NewSPF(client)},
		engine.Registration{ID: "email.dmarc", Check: checkemail.NewDMARC(client, domains...)},
		engine.Registration{ID: "email.dkim", Check: checkemail.NewDKIM(client, selectors)},
		engine.Registration{ID: "tls.certificate", Check: checktls.NewCertificate(client)},
		engine.Registration{ID: "tls.protocols", Check: checktls.NewProtocols(client)},
		engine.Registration{ID: "http.response", Check: checkhttp.NewResponse(client)},
	)
}

func expectWithGuard(guard *netguard.Guard, selectors map[string][]string) func(planner.Check, netguard.Handle) *engine.Scope {
	return func(c planner.Check, h netguard.Handle) *engine.Scope {
		switch c.ID {
		case "dns.resolution":
			return &engine.Scope{Expected: []string{"dns:" + c.Target + ":A", "dns:" + c.Target + ":AAAA"}}
		case "dns.zone":
			ns, okNS := h.Observed("dns:" + c.Target + ":NS")
			soa, okSOA := h.Observed("dns:" + c.Target + ":SOA")
			if okNS && okSOA && (ns == "nodata" || ns == "nxdomain") && (soa == "nodata" || soa == "nxdomain") {
				return &engine.Scope{
					NotApplicable:      "no_zone_data_at_name",
					NotApplicableBasis: []string{"dns:" + c.Target + ":NS", "dns:" + c.Target + ":SOA"},
				}
			}
			return &engine.Scope{Expected: []string{"dns:" + c.Target + ":NS", "dns:" + c.Target + ":SOA"}}
		case "dns.caa":
			members := filterObservedPrefix(h.ObservedMembers(), "dns:")
			if len(members) == 0 {
				members = []string{"dns:" + c.Target + ":CAA"}
			}
			return &engine.Scope{Expected: members}
		case "dns.dnssec":
			return &engine.Scope{Expected: []string{"dns:" + c.Target + ":DS", "dns:" + c.Target + ":DNSKEY"}}
		case "email.mx":
			return &engine.Scope{Expected: []string{"dns:" + c.Target + ":MX"}}
		case "email.spf":
			return &engine.Scope{Expected: []string{"dns:" + c.Target + ":TXT"}}
		case "email.dmarc":
			members := filterObservedPrefix(h.ObservedMembers(), "dns:_dmarc.")
			if len(members) == 0 {
				members = []string{"dns:_dmarc." + c.Target + ":TXT"}
			}
			return &engine.Scope{Expected: members}
		case "email.dkim":
			sels := normalizeSelectors(selectors[c.Target])
			if len(sels) == 0 {
				return &engine.Scope{NotApplicable: "no_dkim_selectors_declared"}
			}
			exp := make([]string, len(sels))
			for i, sel := range sels {
				exp[i] = "dns:" + sel + "._domainkey." + c.Target + ":TXT"
			}
			return &engine.Scope{Expected: exp}
		case "tls.certificate":
			return scopeCertificate(guard, h)
		case "tls.protocols":
			return scopeProtocols(guard, h)
		case "http.response":
			return scopeHTTP(guard, h)
		default:
			return nil
		}
	}
}

func filterObservedPrefix(members []string, prefix string) []string {
	var out []string
	for _, m := range members {
		if strings.HasPrefix(m, prefix) {
			out = append(out, m)
			if len(out) >= findings.MaxObservations {
				break
			}
		}
	}
	return out
}

func normalizeSelectors(raw []string) []string {
	var out []string
	for _, s := range raw {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
		if len(out) == findings.MaxObservations {
			break
		}
	}
	return out
}

func populationOrObserved(guard *netguard.Guard, h netguard.Handle) ([]netip.Addr, bool) {
	if guard != nil {
		if addrs, ok := guard.Population(h); ok && len(addrs) > 0 {
			return addrs, true
		}
	}
	return nil, false
}

func scopeCertificate(guard *netguard.Guard, h netguard.Handle) *engine.Scope {
	addrs, known := populationOrObserved(guard, h)
	if !known {
		exp := filterObservedPrefix(h.ObservedMembers(), "tls:")
		if len(exp) == 0 {
			return nil
		}
		return &engine.Scope{Expected: exp}
	}
	n := min(len(addrs), 4)
	exp := make([]string, n)
	for i := range n {
		exp[i] = "tls:" + addrs[i].String()
	}
	if len(addrs) <= 4 {
		return &engine.Scope{Expected: exp, PopulationKnown: true}
	}
	untestedCount := len(addrs) - 4
	popKnown := len(addrs) <= findings.MaxObservations
	if !popKnown {
		untestedCount = findings.MaxObservations - len(exp)
	}
	untested := make([]string, 0, untestedCount)
	for i := 4; i < len(addrs) && len(exp)+len(untested) < findings.MaxObservations; i++ {
		untested = append(untested, "tls:"+addrs[i].String())
	}
	return &engine.Scope{Expected: exp, Untested: untested, Sampling: "first-four-addresses", PopulationKnown: popKnown}
}

func scopeProtocols(guard *netguard.Guard, h netguard.Handle) *engine.Scope {
	addrs, known := populationOrObserved(guard, h)
	if !known {
		exp := filterObservedPrefix(h.ObservedMembers(), "tls:")
		if len(exp) == 0 {
			return nil
		}
		return &engine.Scope{Expected: exp, Sampling: "first-address"}
	}
	first := addrs[0].String()
	exp := []string{"tls:" + first + ":1.0", "tls:" + first + ":1.1", "tls:" + first + ":1.2", "tls:" + first + ":1.3"}
	popKnown := len(exp)+(len(addrs)-1) <= findings.MaxObservations
	var untested []string
	for i := 1; i < len(addrs) && len(exp)+len(untested) < findings.MaxObservations; i++ {
		untested = append(untested, "tls:"+addrs[i].String())
	}
	return &engine.Scope{Expected: exp, Untested: untested, Sampling: "first-address", PopulationKnown: popKnown}
}

func scopeHTTP(guard *netguard.Guard, h netguard.Handle) *engine.Scope {
	addrs, known := populationOrObserved(guard, h)
	if !known {
		exp := filterObservedPrefix(h.ObservedMembers(), "http:")
		if len(exp) == 0 {
			return nil
		}
		return &engine.Scope{Expected: exp, Sampling: "first-address"}
	}
	exp := []string{"http:" + addrs[0].String()}
	popKnown := len(addrs) <= findings.MaxObservations
	var untested []string
	for i := 1; i < len(addrs) && len(exp)+len(untested) < findings.MaxObservations; i++ {
		untested = append(untested, "http:"+addrs[i].String())
	}
	return &engine.Scope{Expected: exp, Untested: untested, Sampling: "first-address", PopulationKnown: popKnown}
}
