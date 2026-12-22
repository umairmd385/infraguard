package netguard

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"github.com/miekg/dns"
)

// ErrControlProof reports failure to verify active target ownership or CIDR pinning.
var ErrControlProof = errors.New("active control verification failed")

// VerifyControl verifies active-target prerequisites for a planned target handle:
//   - For active/public domain targets: live DNS TXT at _infraguard.<name>
//     must contain "infraguard-verify=<verification_token>" (without logging the token).
//   - For domain targets (public or private): all resolved A/AAAA addresses must
//     exist and fall strictly inside the grant's CIDRs + destination policy.
//   - For CIDR targets: verifies the prefix's addresses satisfy the grant policy.
func (g *Guard) VerifyControl(ctx context.Context, h Handle) ([]netip.Addr, error) {
	if g.run.Activity() != "active" {
		return nil, g.refuse("control_proof", "", "control:verify")
	}
	got, err := perform(ctx, g, h, "control:verify", func(ctx context.Context) ([]netip.Addr, error) {
		if pfx, perr := netip.ParsePrefix(h.h.asset); perr == nil {
			if !g.permit([]netip.Addr{pfx.Addr()}) {
				return nil, errors.Join(ErrBlocked, g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "cidr_refused"}))
			}
			for _, ex := range g.run.ExcludedCIDRs() {
				if ex.Overlaps(pfx) {
					return nil, errors.Join(ErrBlocked, g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "cidr_refused"}))
				}
			}
			_ = g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "verified_cidr"})
			return []netip.Addr{pfx.Addr()}, nil
		}

		if g.run.Network() == "public" {
			want := "infraguard-verify=" + g.run.VerificationToken()
			txtAns, terr := g.resolve(ctx, h.h, "_infraguard."+h.h.asset, dns.TypeTXT)
			if terr != nil {
				_ = g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "txt_error"})
				return nil, terr
			}
			matched := slices.ContainsFunc(txtAns.Records, func(r Record) bool { return r.Value == want })
			if !matched {
				_ = g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "missing_token"})
				return nil, ErrControlProof
			}
		}

		addrs, rerr := g.resolveProvider(ctx, h.h, h.h.asset)
		if rerr != nil {
			_ = g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "dns_unresolved"})
			return nil, rerr
		}
		if !g.permit(addrs) {
			_ = g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "ip_outside_grant"})
			return nil, ErrBlocked
		}
		if err := g.record("control_proof", map[string]string{"asset": h.h.asset, "outcome": "verified"}); err != nil {
			return nil, err
		}
		return addrs, nil
	})
	if err == nil {
		got = g.pin(h.h.asset, got) // what an active proxy may reach
		h.complete("control:"+h.h.asset, "verified")
	}
	return got, err
}
