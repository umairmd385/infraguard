package email

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const spfID = "email.spf"

// SPF checks the Sender Policy Framework TXT record at the target name without
// evaluating nested includes or redirects.
type SPF struct{ q Querier }

// NewSPF constructs the email.spf check.
func NewSPF(q Querier) SPF { return SPF{q: q} }

func (SPF) Version() string { return version }

func (SPF) Operations(target string) []string {
	return []string{"dns:" + target + ":TXT"}
}

func (c SPF) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	ans, err := c.q.Query(ctx, h, target, "TXT")
	if err != nil {
		return engine.Result{}, err
	}
	obs := observed("dns:" + target + ":TXT")

	var spfRecords []string
	if ans.Outcome == "answer" {
		for _, r := range ans.Records {
			if isSPF1(r.Value) {
				spfRecords = append(spfRecords, r.Value)
			}
		}
	}

	if len(spfRecords) == 0 {
		ev, err := dnsEvidence(target, "TXT", "spf_missing")
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(spfID, target, "spf-missing", findings.Warning, "low", "high",
			"No SPF policy record published",
			"Without an SPF record at this name, receiving mail servers cannot verify authorized sending hosts for this domain.",
			"Query TXT records at "+target+" for a v=spf1 policy.",
			"Publish a single v=spf1 TXT record declaring authorized senders, or v=spf1 -all if the domain sends no mail.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	if len(spfRecords) > 1 {
		ev, err := dnsEvidence(target, "TXT", fmt.Sprintf("spf_count=%d", len(spfRecords)))
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(spfID, target, "spf-multiple", findings.Fail, "medium", "high",
			"Multiple SPF records published",
			"RFC 7208 prohibits publishing more than one v=spf1 TXT record; receivers return PermError when multiple SPF records exist.",
			"Inspect all TXT records at "+target+".",
			"Merge the policies into a single v=spf1 TXT record.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	parsed, ok := parseSPF(spfRecords[0])
	if !ok {
		return engine.Result{
			State:        findings.Unknown,
			Reason:       "unparseable_spf",
			Observations: obs,
		}, nil
	}

	ev, err := dnsEvidence(target, "TXT", fmt.Sprintf("lookups=%d all=%s redirect=%t ptr=%t nested_evaluated=false",
		parsed.lookups, parsed.allQual, parsed.hasRedirect, parsed.hasPTR))
	if err != nil {
		return engine.Result{}, err
	}

	var found []findings.Finding
	add := func(key string, state findings.State, sev, conf, title, impact, rem string) error {
		f, err := makeFinding(spfID, target, key, state, sev, conf, title, impact,
			"Inspect the parsed SPF terms at "+target+".", rem, ev)
		if err != nil {
			return err
		}
		found = append(found, f)
		return nil
	}

	switch parsed.allQual {
	case "+":
		if err := add("spf-allow-all", findings.Fail, "high", "high",
			"SPF policy allows any sender (+all)",
			"The +all or bare all mechanism permits any IP address on the Internet to pass SPF checks for this domain.",
			"Replace +all/all with -all (or ~all during staged rollout)."); err != nil {
			return engine.Result{}, err
		}
	case "?":
		if err := add("spf-neutral-all", findings.Warning, "medium", "high",
			"SPF policy uses neutral qualifier (?all)",
			"A ?all mechanism (or an SPF policy lacking both all and redirect) gives a neutral result for unauthorized senders rather than failing them.",
			"Replace ?all with -all once all legitimate senders are listed."); err != nil {
			return engine.Result{}, err
		}
	case "~":
		if err := add("spf-softfail-all", findings.Warning, "low", "high",
			"SPF policy uses softfail (~all)",
			"~all marks unauthorized senders as SoftFail rather than Fail (-all), which is weaker enforcement.",
			"Tighten ~all to -all after verifying all legitimate sending infrastructure."); err != nil {
			return engine.Result{}, err
		}
	}

	if parsed.broad != "" && parsed.allQual != "+" {
		if err := add("spf-broad-range", findings.Fail, "high", "high",
			"SPF policy authorizes most of the Internet",
			"A passing address range this wide lets almost any sender pass SPF for this domain.",
			"Replace the range with the specific addresses that send mail for this domain."); err != nil {
			return engine.Result{}, err
		}
	}

	if parsed.hasPTR {
		if err := add("spf-ptr", findings.Warning, "low", "high",
			"SPF policy uses deprecated ptr mechanism",
			"RFC 7208 discourages the ptr mechanism because it is slow, unreliable, and adds DNS lookup load on receivers.",
			"Replace ptr mechanisms with explicit ip4, ip6, a, or mx mechanisms."); err != nil {
			return engine.Result{}, err
		}
	}

	if parsed.lookups > 10 {
		if err := add("spf-lookup-limit", findings.Warning, "medium", "medium",
			"Visible SPF record exceeds 10 DNS-lookup terms",
			fmt.Sprintf("The top-level SPF record contains %d DNS-lookup-causing terms (exceeding RFC 7208's 10-lookup limit); actual runtime lookups depend on evaluation order and nested policies, which were not evaluated.", parsed.lookups),
			"Consolidate include/a/mx/exists/redirect terms to stay within 10 DNS lookups."); err != nil {
			return engine.Result{}, err
		}
	}

	if len(found) == 0 && parsed.hasRedirect && parsed.allQual == "" {
		// Redirect target is never queried; nested policy validity cannot be established.
		return engine.Result{
			State:        findings.Unknown,
			Reason:       "nested_policy_not_evaluated",
			Observations: obs,
		}, nil
	}

	// RFC 7208 separates terms with spaces only, and receivers differ on a tab:
	// report what a lenient one would allow, but never pass such a record.
	if len(found) == 0 && strings.ContainsRune(spfRecords[0], '\t') {
		return engine.Result{State: findings.Unknown, Reason: "unparseable_spf", Observations: obs}, nil
	}

	return finish(obs, found), nil
}

func isSPF1(s string) bool {
	if len(s) < 6 || !strings.EqualFold(s[:6], "v=spf1") {
		return false
	}
	return len(s) == 6 || s[6] == ' ' || s[6] == '\t' || s[6] < 0x20 || s[6] == 0x7f
}

type spfParsed struct {
	lookups     int
	allQual     string // "+", "-", "~", "?", or ""
	hasRedirect bool
	hasPTR      bool
	broad       string // a pass mechanism covering most of the address space
}

func parseSPF(raw string) (spfParsed, bool) {
	// SPF is ASCII; a Unicode space must not be read as a term separator.
	if hasControlChar(strings.ReplaceAll(raw, "\t", " ")) || strings.ContainsFunc(raw, func(r rune) bool { return r > 0x7f }) {
		return spfParsed{}, false
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		return spfParsed{}, false
	}
	var out spfParsed
	seenAll := false
	for _, term := range fields[1:] {
		if name, val, hasEq := strings.Cut(term, "="); hasEq && !strings.HasPrefix(term, "+") && !strings.HasPrefix(term, "-") && !strings.HasPrefix(term, "~") && !strings.HasPrefix(term, "?") {
			mod := strings.ToLower(name)
			if val == "" || !validSPFName(mod) {
				return spfParsed{}, false
			}
			if mod == "redirect" {
				if out.hasRedirect {
					return spfParsed{}, false
				}
				out.hasRedirect = true
				out.lookups++
			}
			continue
		}

		qual := "+"
		body := term
		switch term[0] {
		case '+', '-', '~', '?':
			qual = term[:1]
			body = term[1:]
		}
		if body == "" {
			return spfParsed{}, false
		}
		// a and mx may end in "/ip4-length", "//ip6-length" or both.
		var len4, len6 string
		if m := dualCIDR.FindStringSubmatch(body); m != nil {
			if name, _, _ := strings.Cut(m[1], ":"); strings.EqualFold(name, "a") || strings.EqualFold(name, "mx") {
				body, len4, len6 = m[1], m[2], m[3]
			}
		}
		mech, arg, hasColon := strings.Cut(body, ":")
		mech, cidrPart, hasSlash := strings.Cut(mech, "/")
		mech = strings.ToLower(mech)
		if hasColon && arg == "" || hasSlash && cidrPart == "" {
			return spfParsed{}, false
		}
		switch mech {
		case "all":
			if hasColon || hasSlash {
				return spfParsed{}, false
			}
			if !seenAll {
				out.allQual = qual
				seenAll = true
			}
		case "include", "exists":
			if !hasColon || hasSlash {
				return spfParsed{}, false
			}
			out.lookups++
		case "a", "mx":
			bits4, ok4 := cidrLength(len4, 32)
			bits6, ok6 := cidrLength(len6, 128)
			if hasSlash || !ok4 || !ok6 {
				return spfParsed{}, false
			}
			out.lookups++
			if qual == "+" && !seenAll && (bits4 < minBits4 || bits6 < minBits6) {
				out.broad = term
			}
		case "ptr":
			if hasSlash {
				return spfParsed{}, false
			}
			out.hasPTR = true
			out.lookups++
		case "ip4":
			if !hasColon || hasSlash || !validSPFIP(arg, false) {
				return spfParsed{}, false
			}
			if qual == "+" && !seenAll && broadRange(arg) {
				out.broad = term
			}
		case "ip6":
			if !hasColon || hasSlash || !validSPFIP(arg, true) {
				return spfParsed{}, false
			}
			if qual == "+" && !seenAll && broadRange(arg) {
				out.broad = term
			}
		default:
			return spfParsed{}, false
		}
	}
	if !seenAll && !out.hasRedirect {
		// RFC 7208 §4.7: reaching the end without match defaults to neutral.
		out.allQual = "?"
	}
	return out, true
}

var dualCIDR = regexp.MustCompile(`^(.*?)(?:/([0-9]+))?(?://([0-9]+))?$`)

// cidrLength reads an optional prefix length; an absent one means one address.
func cidrLength(s string, size int) (int, bool) {
	if s == "" {
		return size, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n <= size && s == strconv.Itoa(n)
}

// Shorter prefixes than these authorize most of the Internet.
const minBits4, minBits6 = 8, 16

// broadRange reports a prefix so short that no sender list could mean it.
func broadRange(arg string) bool {
	p, err := netip.ParsePrefix(arg)
	if err != nil {
		return false
	}
	if p.Addr().Is4() {
		return p.Bits() < minBits4
	}
	return p.Bits() < minBits6
}

func validSPFIP(arg string, wantV6 bool) bool {
	if p, err := netip.ParsePrefix(arg); err == nil {
		return p.Addr().Is6() == wantV6
	}
	if a, err := netip.ParseAddr(arg); err == nil {
		return a.Is6() == wantV6
	}
	return false
}

func validSPFName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
