package dns

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const (
	caaID       = "dns.caa"
	maxCAAWalk  = 8
	caaFlagCrit = 0x80
)

// CAA discovers CAA records per RFC 8659 and reports issuance restrictions.
type CAA struct{ q Querier }

// NewCAA constructs the dns.caa check.
func NewCAA(q Querier) CAA { return CAA{q: q} }

func (CAA) Version() string { return version }

func (CAA) Operations(target string) []string {
	names := caaNames(target)
	ops := make([]string, len(names))
	for i, n := range names {
		ops[i] = "dns:" + n + ":CAA"
	}
	return ops
}

func caaNames(target string) []string {
	var out []string
	for cur := target; cur != "" && len(out) < maxCAAWalk; {
		out = append(out, cur)
		_, rest, ok := strings.Cut(cur, ".")
		if !ok {
			break
		}
		cur = rest
	}
	return out
}

func (c CAA) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	var obs []findings.Observation
	var foundName string
	var records []netguard.Record

	for _, name := range caaNames(target) {
		ans, err := c.q.Query(ctx, h, name, "CAA")
		if err != nil {
			return engine.Result{}, err
		}
		obs = append(obs, findings.Observation{ID: "dns:" + name + ":CAA", Status: findings.Observed})
		if ans.Outcome == "answer" && len(ans.Records) > 0 {
			foundName = name
			records = ans.Records
			break
		}
	}

	if foundName == "" {
		ev, err := dnsEvidence(target, "CAA", "none")
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(caaID, target, "no-effective-caa", "low", "high",
			"No effective CAA issuance restriction",
			"No CAA record set was found for this domain or its queried parent names, leaving any publicly trusted CA unrestricted.",
			"Query CAA records at the domain and its parent zones.",
			"Publish a CAA record with an issue property naming authorized certificate authorities (or ';' to forbid issuance).",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	var (
		hasIssue        bool
		unknownCritical []string
		summaryParts    []string
	)
	for _, r := range records {
		flags, tag, val, err := parseCAA(r.Value)
		if err != nil {
			return engine.Result{}, err
		}
		switch tag {
		case "issue":
			hasIssue = true
			summaryParts = append(summaryParts, fmt.Sprintf("%d issue %s", flags, val))
		case "issuewild":
			// IG-M2P-R2-03: issuewild restricts wildcard issuance only.
			summaryParts = append(summaryParts, fmt.Sprintf("%d issuewild %s", flags, val))
		case "iodef":
			// Reporting property only; imposes no issuance restriction.
			summaryParts = append(summaryParts, fmt.Sprintf("%d iodef", flags))
		default:
			if flags&caaFlagCrit != 0 {
				unknownCritical = append(unknownCritical, tag)
			}
			summaryParts = append(summaryParts, fmt.Sprintf("%d %s", flags, tag))
		}
	}

	ev, err := dnsEvidence(foundName, "CAA", strings.Join(summaryParts, "; "))
	if err != nil {
		return engine.Result{}, err
	}

	var found []findings.Finding
	if len(unknownCritical) > 0 {
		slices.Sort(unknownCritical)
		unknownCritical = slices.Compact(unknownCritical)
		f, err := makeFinding(caaID, target, "caa-unknown-critical", "low", "high",
			"CAA record sets critical flag on unknown tag",
			"RFC 8659 requires CAs to refuse certificate issuance when an unknown CAA property has the issuer-critical flag set ("+strings.Join(unknownCritical, ", ")+").",
			"Inspect CAA properties at "+foundName+" for critical tags.",
			"Remove unknown critical CAA tags or verify your intended CA explicitly supports them.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		found = append(found, f)
	}
	if !hasIssue {
		f, err := makeFinding(caaID, target, "no-effective-caa", "low", "high",
			"CAA record set imposes no ordinary issuance restriction",
			"The observed CAA record set contains only reporting (iodef) or wildcard-only (issuewild) properties and does not restrict ordinary certificate issuance.",
			"Inspect CAA properties at "+foundName+" for an issue tag.",
			"Add one or more CAA issue properties authorizing specific certificate authorities.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		found = append(found, f)
	}

	return finish(obs, found), nil
}

func parseCAA(raw string) (flags uint8, tag, val string, err error) {
	s := strings.TrimSpace(raw)
	flagStr, rest, ok := cutSpace(s)
	if !ok {
		return 0, "", "", fmt.Errorf("%w: malformed CAA record", netguard.ErrDNS)
	}
	f64, err := strconv.ParseUint(flagStr, 10, 8)
	if err != nil {
		return 0, "", "", fmt.Errorf("%w: invalid CAA flags", netguard.ErrDNS)
	}
	tagStr, valStr, ok := cutSpace(rest)
	if !ok || !validCAATag(tagStr) {
		return 0, "", "", fmt.Errorf("%w: invalid CAA tag", netguard.ErrDNS)
	}
	val, err = unquoteCAAValue(valStr)
	if err != nil {
		return 0, "", "", err
	}
	return uint8(f64), strings.ToLower(tagStr), val, nil
}

func cutSpace(s string) (head, tail string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i <= 0 {
		return "", "", false
	}
	return s[:i], strings.TrimLeft(s[i:], " \t"), true
}

func validCAATag(tag string) bool {
	if tag == "" || len(tag) > 64 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func unquoteCAAValue(s string) (string, error) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		u, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("%w: invalid quoted CAA value", netguard.ErrDNS)
		}
		return u, nil
	}
	if strings.ContainsAny(s, "\" \t") {
		return "", fmt.Errorf("%w: malformed CAA value", netguard.ErrDNS)
	}
	return s, nil
}
