package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const resolutionID = "dns.resolution"

// Resolution checks forward address resolution (A and AAAA) for a domain.
type Resolution struct{ q Querier }

// NewResolution constructs the dns.resolution check.
func NewResolution(q Querier) Resolution { return Resolution{q: q} }

func (Resolution) Version() string { return version }

func (Resolution) Operations(target string) []string {
	return []string{"dns:" + target + ":A", "dns:" + target + ":AAAA"}
}

func (c Resolution) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	res, err := c.q.Resolve(ctx, h)
	if err != nil {
		return engine.Result{}, err
	}
	if len(res.Blocked) > 0 {
		return engine.Result{}, fmt.Errorf("%w: %s", netguard.ErrBlocked, strings.Join(addressClasses(res.Blocked), ","))
	}
	obs := observed("dns:"+target+":A", "dns:"+target+":AAAA")

	// RFC 8020: NXDOMAIN means the name does not exist for any record type;
	// one family answering while the other returns NXDOMAIN is conflicting.
	if (res.A.Outcome == "answer" && res.AAAA.Outcome == "nxdomain") ||
		(res.AAAA.Outcome == "answer" && res.A.Outcome == "nxdomain") {
		return engine.Result{}, fmt.Errorf("%w: conflicting A (%s) and AAAA (%s) outcomes",
			netguard.ErrDNS, res.A.Outcome, res.AAAA.Outcome)
	}

	evA, err := dnsEvidence(target, "A", fmt.Sprintf("outcome=%s count=%d", res.A.Outcome, res.A.Count))
	if err != nil {
		return engine.Result{}, err
	}
	evAAAA, err := dnsEvidence(target, "AAAA", fmt.Sprintf("outcome=%s count=%d", res.AAAA.Outcome, res.AAAA.Count))
	if err != nil {
		return engine.Result{}, err
	}

	if len(res.Addresses) == 0 {
		if len(res.Aliases) > 0 && (res.A.Outcome == "nxdomain" || res.AAAA.Outcome == "nxdomain") {
			evCNAME, err := dnsEvidence(target, "CNAME", strings.Join(res.Aliases, " -> "))
			if err != nil {
				return engine.Result{}, err
			}
			f, err := makeFinding(resolutionID, target, "dangling-alias", "medium", "medium",
				"Dangling CNAME alias candidate",
				"An alias chain ends at a name that returned NXDOMAIN; if the target is unclaimed on a third-party service it may be susceptible to subdomain takeover, which requires independent verification.",
				"Verify whether the alias target is actively claimed or decommissioned before drawing a takeover conclusion.",
				"Remove the stale CNAME record or reclaim the target resource.",
				evCNAME, evA, evAAAA)
			if err != nil {
				return engine.Result{}, err
			}
			return finish(obs, []findings.Finding{f}), nil
		}
		f, err := makeFinding(resolutionID, target, "no-address", "low", "high",
			"Domain resolved to no IP addresses",
			"Neither A nor AAAA records returned usable addresses for this domain.",
			"Confirm whether this hostname is intended to resolve to an endpoint.",
			"Publish valid A/AAAA records or remove unused DNS entries.",
			evA, evAAAA)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	if res.A.Outcome == "nodata" || res.AAAA.Outcome == "nodata" {
		missing := "AAAA"
		if res.A.Outcome == "nodata" {
			missing = "A"
		}
		f, err := makeFinding(resolutionID, target, "address-family-mismatch", "info", "high",
			"Single address-family resolution ("+missing+" absent)",
			"Only one IP address family resolved while the other returned NODATA; IPv4-only or IPv6-only services are not inherently misconfigured unless dual-stack operation is intended.",
			"Confirm whether dual-stack availability is required for this asset.",
			"Add "+missing+" records if dual-stack reachability is intended.",
			evA, evAAAA)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	return finish(obs, nil), nil
}

func addressClasses(addrs []netip.Addr) []string {
	var classes []string
	add := func(c string) {
		if !slices.Contains(classes, c) {
			classes = append(classes, c)
		}
	}
	for _, a := range addrs {
		a = a.Unmap()
		switch {
		case a.IsLoopback():
			add("loopback")
		case a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast():
			add("link_local")
		case a.IsPrivate():
			add("private")
		case a.IsMulticast() || a.IsUnspecified():
			add("special_use")
		default:
			add("restricted")
		}
	}
	return classes
}
