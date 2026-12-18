package email

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const mxID = "email.mx"

// MX checks mail exchanger records for a domain.
type MX struct{ q Querier }

// NewMX constructs the email.mx check.
func NewMX(q Querier) MX { return MX{q: q} }

func (MX) Version() string { return version }

func (MX) Operations(target string) []string {
	return []string{"dns:" + target + ":MX"}
}

func (c MX) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	ans, err := c.q.Query(ctx, h, target, "MX")
	if err != nil {
		return engine.Result{}, err
	}
	obs := observed("dns:" + target + ":MX")
	if ans.Outcome != "answer" || len(ans.Records) == 0 {
		// SMTP implicit MX (A/AAAA) may still receive mail.
		return engine.Result{
			State:        findings.Unknown,
			Reason:       "no_mx_record_implicit_mx_applies",
			Observations: obs,
		}, nil
	}

	var ipTargets []string
	nullCount := 0
	for _, r := range ans.Records {
		pref, host, err := parseMX(r.Value)
		if err != nil {
			return engine.Result{}, err
		}
		if pref == 0 && host == "." {
			nullCount++
			continue
		}
		if host == "." {
			return engine.Result{}, fmt.Errorf("%w: non-zero preference on root MX", netguard.ErrDNS)
		}
		clean := strings.TrimSuffix(host, ".")
		if clean == "" {
			return engine.Result{}, fmt.Errorf("%w: empty MX host", netguard.ErrDNS)
		}
		if isIPLiteral(clean) {
			if !slices.Contains(ipTargets, clean) {
				ipTargets = append(ipTargets, clean)
			}
		}
	}
	// RFC 7505 / IG-M2P-R2-03: null MX combined with any other MX is malformed.
	if nullCount > 0 && len(ans.Records) > 1 {
		return engine.Result{}, fmt.Errorf("%w: null MX combined with another MX record", netguard.ErrDNS)
	}
	if nullCount == 1 {
		return finish(obs, nil), nil
	}

	var found []findings.Finding
	if len(ipTargets) > 0 {
		ev, err := dnsEvidence(target, "MX", strings.Join(ipTargets, ","))
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(mxID, target, "mx-target-is-ip", findings.Warning, "low", "high",
			"MX record points to an IP address literal",
			"RFC 5321 requires MX exchange targets to be domain names, not IP addresses; some mail relays reject or fail to route IP-literal MX targets.",
			"Inspect the MX records published at "+target+".",
			"Replace IP-literal MX targets with canonical hostnames that resolve to A/AAAA records.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		found = append(found, f)
	}
	return finish(obs, found), nil
}

func parseMX(raw string) (uint16, string, error) {
	fields := strings.Fields(raw)
	if len(fields) != 2 {
		return 0, "", fmt.Errorf("%w: malformed MX record", netguard.ErrDNS)
	}
	pref, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return 0, "", fmt.Errorf("%w: invalid MX preference", netguard.ErrDNS)
	}
	return uint16(pref), strings.ToLower(fields[1]), nil
}

func isIPLiteral(s string) bool {
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	_, err := netip.ParseAddr(s)
	return err == nil
}
