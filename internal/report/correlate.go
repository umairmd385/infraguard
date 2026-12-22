// Package report implements M5 offline findings correlation, remediation ordering,
// and injection-safe HTML report rendering (FINDINGS-SCHEMA, THREAT-MODEL T10, F09).
package report

import (
	"cmp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
)

var severityRank = map[string]int{
	"critical": 5,
	"high":     4,
	"medium":   3,
	"low":      2,
	"info":     1,
}

var severityOrder = []string{"", "info", "low", "medium", "high", "critical"}

// Step is one finding ordered inside a per-asset remediation sequence.
type Step struct {
	Order   int
	Finding findings.Finding
	Note    string
}

// ActionGroup correlates all findings, dependency notes, verification hints,
// and passive inventory under one asset (Phase R3).
type ActionGroup struct {
	Asset       string
	AssetKind   string
	ResolvedIPs []string
	HighestRank int
	HighestSev  string
	Steps       []Step
	Notes       []string
	VerifyCmds  []string
	Discovered  []findings.DiscoveredAsset
}

// Correlate groups findings per asset and orders them by remediation
// dependencies, severity, check ID, stable key, and finding ID. Accepted
// findings need no remediation and are returned separately, in report order.
// They still count as unmet prerequisites of the live findings on their asset.
func Correlate(rep findings.Report) (groups []ActionGroup, accepted []findings.Finding) {
	type bucket struct {
		kind  string
		asset string
		ips   map[string]bool
		finds []findings.Finding
		disc  []findings.DiscoveredAsset
	}
	byKey := map[string]*bucket{}
	acceptedOn := map[string][]findings.Finding{}
	ensure := func(kind, asset string) *bucket {
		k := kind + "\x00" + asset
		b, ok := byKey[k]
		if !ok {
			b = &bucket{kind: kind, asset: asset, ips: map[string]bool{}}
			byKey[k] = b
		}
		return b
	}

	for _, f := range rep.Findings {
		if f.Acceptance != nil {
			accepted = append(accepted, f)
			k := f.Asset.Kind + "\x00" + f.Asset.Name
			acceptedOn[k] = append(acceptedOn[k], f)
			continue
		}
		b := ensure(f.Asset.Kind, f.Asset.Name)
		b.finds = append(b.finds, f)
		for _, ip := range f.Asset.ResolvedIPs {
			b.ips[ip] = true
		}
	}
	for _, d := range rep.Discovered {
		if b, ok := byKey["domain\x00"+d.ParentDomain]; ok {
			b.disc = append(b.disc, d)
		}
		if d.Name != d.ParentDomain {
			if b, ok := byKey["domain\x00"+d.Name]; ok {
				b.disc = append(b.disc, d)
			}
		}
	}

	groups = make([]ActionGroup, 0, len(byKey))
	for _, b := range byKey {
		hasTLS, hasHSTSOrCookie := false, false
		hasSPFOrDKIM, hasDMARC := false, false
		hasCertDiff, hasEmail := false, false
		maxRank := 0
		for _, f := range b.finds {
			maxRank = max(maxRank, severityRank[f.Severity])
		}
		openTLS, openSPFOrDKIM, openCertDiff := false, false, false // accepted prerequisites
		for _, f := range slices.Concat(b.finds, acceptedOn[b.kind+"\x00"+b.asset]) {
			isAccepted := f.Acceptance != nil
			switch {
			case strings.HasPrefix(f.CheckID, "tls."):
				hasTLS = true
				openTLS = openTLS || isAccepted
				if f.Key == "cert-differs-by-address" {
					hasCertDiff = true
					openCertDiff = openCertDiff || isAccepted
				}
			case f.CheckID == "http.response" && (f.Key == "hsts-missing" || strings.HasPrefix(f.Key, "cookie:") || strings.HasPrefix(f.Key, "cookie-")):
				hasHSTSOrCookie = true
			case f.CheckID == "email.spf" || f.CheckID == "email.dkim":
				hasSPFOrDKIM = true
				openSPFOrDKIM = openSPFOrDKIM || isAccepted
				hasEmail = true
			case f.CheckID == "email.dmarc":
				hasDMARC = true
				hasEmail = true
			case strings.HasPrefix(f.CheckID, "email."):
				hasEmail = true
			}
		}

		stillOpen := func(accepted bool) string {
			if accepted {
				return " Part of this prerequisite is accepted but still open."
			}
			return ""
		}

		var notes []string
		if hasTLS && hasHSTSOrCookie {
			notes = append(notes, "TLS -> HSTS prerequisite: resolve TLS certificate and protocol findings before enforcing long-lived HSTS."+stillOpen(openTLS))
		}
		if hasSPFOrDKIM && hasDMARC {
			notes = append(notes, "Email auth staging: align SPF and DKIM before tightening DMARC policy to p=quarantine or p=reject."+stillOpen(openSPFOrDKIM))
		}
		if hasCertDiff {
			notes = append(notes, "Origin consistency: synchronize certificates across all resolved IPs before renewing."+stillOpen(openCertDiff))
		}

		phase := func(f findings.Finding) int {
			switch {
			case hasTLS && hasHSTSOrCookie && strings.HasPrefix(f.CheckID, "tls."):
				return 1
			case hasTLS && hasHSTSOrCookie && f.CheckID == "http.response" && (f.Key == "hsts-missing" || strings.HasPrefix(f.Key, "cookie:") || strings.HasPrefix(f.Key, "cookie-")):
				return 3
			case hasSPFOrDKIM && hasDMARC && (f.CheckID == "email.spf" || f.CheckID == "email.dkim"):
				return 1
			case hasSPFOrDKIM && hasDMARC && f.CheckID == "email.dmarc":
				return 3
			default:
				return 2
			}
		}

		sorted := slices.Clone(b.finds)
		slices.SortFunc(sorted, func(a, c findings.Finding) int {
			return cmp.Or(
				cmp.Compare(phase(a), phase(c)),
				cmp.Compare(severityRank[c.Severity], severityRank[a.Severity]),
				cmp.Compare(a.CheckID, c.CheckID),
				cmp.Compare(a.Key, c.Key),
				cmp.Compare(a.ID, c.ID),
			)
		})

		steps := make([]Step, len(sorted))
		for i, f := range sorted {
			var note string
			switch {
			case hasTLS && hasHSTSOrCookie && strings.HasPrefix(f.CheckID, "tls."):
				note = "Prerequisite before enabling HSTS"
			case hasTLS && hasHSTSOrCookie && phase(f) == 3:
				note = "Apply after TLS prerequisite"
				if openTLS {
					note += " (part of it is accepted but still open)"
				}
			case hasSPFOrDKIM && hasDMARC && (f.CheckID == "email.spf" || f.CheckID == "email.dkim"):
				note = "Prerequisite before strict DMARC"
			case hasSPFOrDKIM && hasDMARC && f.CheckID == "email.dmarc":
				note = "Enforce after SPF and DKIM align"
				if openSPFOrDKIM {
					note += " (part of it is accepted but still open)"
				}
			}
			steps[i] = Step{Order: i + 1, Finding: f, Note: note}
		}

		ips := make([]string, 0, len(b.ips))
		for ip := range b.ips {
			ips = append(ips, ip)
		}
		slices.Sort(ips)

		disc := slices.Clone(b.disc)
		slices.SortFunc(disc, func(a, c findings.DiscoveredAsset) int {
			return cmp.Or(cmp.Compare(a.Name, c.Name), cmp.Compare(a.Source, c.Source))
		})

		var cmds []string
		if b.kind == "domain" {
			if canon, err := hostname.Canonical(b.asset); err == nil {
				if hasEmail {
					cmds = append(cmds, "dig TXT _dmarc."+canon)
				}
				if hasTLS {
					cmds = append(cmds, "openssl s_client -connect "+canon+":443 -servername "+canon)
				}
			}
		}

		groups = append(groups, ActionGroup{
			Asset:       b.asset,
			AssetKind:   b.kind,
			ResolvedIPs: ips,
			HighestRank: maxRank,
			HighestSev:  severityOrder[maxRank],
			Steps:       steps,
			Notes:       notes,
			VerifyCmds:  cmds,
			Discovered:  disc,
		})
	}

	slices.SortFunc(groups, func(a, b ActionGroup) int {
		return cmp.Or(
			cmp.Compare(b.HighestRank, a.HighestRank),
			cmp.Compare(a.AssetKind, b.AssetKind),
			cmp.Compare(a.Asset, b.Asset),
		)
	})
	return groups, accepted
}
