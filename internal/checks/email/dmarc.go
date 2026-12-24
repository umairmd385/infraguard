package email

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/hostname"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const dmarcID = "email.dmarc"

// DMARC inspects the DMARC policy TXT record at _dmarc.<target> only
// (RFC 9989 DNS tree walks are not performed).
type DMARC struct {
	q        Querier
	declared []string
}

// NewDMARC constructs the email.dmarc check.
// declared are the run's domains: a policy is inherited only from one of them.
func NewDMARC(q Querier, declared ...string) DMARC { return DMARC{q: q, declared: declared} }

func (DMARC) Version() string { return version }

func (c DMARC) Operations(target string) []string {
	ops := []string{"dns:_dmarc." + target + ":TXT"}
	for _, parent := range hostname.DeclaredParents(target, c.declared) {
		ops = append(ops, "dns:_dmarc."+parent+":TXT")
	}
	return ops
}

func (c DMARC) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	qname := "_dmarc." + target
	ans, err := c.q.Query(ctx, h, qname, "TXT")
	if err != nil {
		return engine.Result{}, err
	}
	obs := observed("dns:" + qname + ":TXT")

	records := dmarcRecords(ans)
	if len(records) == 0 {
		return c.inherited(ctx, h, target, obs)
	}

	if len(records) > 1 {
		ev, err := dnsEvidence(qname, "TXT", fmt.Sprintf("dmarc_count=%d", len(records)))
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(dmarcID, target, "dmarc-multiple", findings.Fail, "medium", "high",
			"Multiple DMARC policy records published",
			"RFC 9989 requires at most one v=DMARC1 record at a DNS node; multiple records cause receivers to discard the DMARC policy.",
			"Query TXT records at "+qname+".",
			"Keep a single v=DMARC1 TXT record at "+qname+".",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	parsed, ok := parseDMARC(records[0])
	if !ok {
		ev, err := dnsEvidence(qname, "TXT", "invalid_dmarc_syntax")
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(dmarcID, target, "dmarc-invalid", findings.Fail, "medium", "high",
			"Malformed DMARC policy record",
			"The DMARC TXT record fails RFC 9989 tag/value validation and will be ignored or rejected by receivers.",
			"Inspect the DMARC record syntax at "+qname+".",
			"Correct the DMARC record syntax (starting with v=DMARC1; p=none|quarantine|reject).",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	ev, err := dnsEvidence(qname, "TXT", fmt.Sprintf("p=%s sp=%s t=%s rua=%t", parsed.p, parsed.sp, parsed.t, parsed.hasRUA))
	if err != nil {
		return engine.Result{}, err
	}

	if parsed.p == "none" {
		f, err := makeFinding(dmarcID, target, "dmarc-monitoring-only", findings.Warning, "medium", "high",
			"DMARC policy is monitoring-only (p=none)",
			"A p=none policy requests reports only and does not instruct receivers to quarantine or reject unauthenticated mail.",
			"Inspect the DMARC policy at "+qname+".",
			"Move from p=none to p=quarantine or p=reject once SPF/DKIM alignment is verified.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	if parsed.t == "y" {
		// RFC 9989 test mode weakens quarantine/reject enforcement by one level.
		f, err := makeFinding(dmarcID, target, "dmarc-test-mode", findings.Warning, "low", "high",
			"DMARC policy has test mode enabled (t=y)",
			"RFC 9989 test mode (t=y) instructs receivers to apply one level weaker enforcement than the declared p= policy.",
			"Inspect the DMARC t= tag at "+qname+".",
			"Remove t=y (or set t=n) once testing is complete so "+parsed.p+" takes full effect.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	if parsed.sp == "none" {
		f, err := makeFinding(dmarcID, target, "dmarc-subdomain-monitoring-only", findings.Warning, "medium", "high",
			"DMARC leaves subdomains unprotected (sp=none)",
			"An sp=none policy lets unauthenticated mail using any subdomain be delivered, whatever p= says.",
			"Inspect the DMARC sp= tag at "+qname+".",
			"Remove sp=none or set sp=quarantine or sp=reject.",
			ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}

	return finish(obs, nil), nil
}

func dmarcRecords(ans netguard.Answer) []string {
	var records []string
	if ans.Outcome == "answer" {
		for _, r := range ans.Records {
			if isDMARC1(r.Value) {
				records = append(records, r.Value)
			}
		}
	}
	return records
}

// inherited judges the policy target receives from the nearest declared parent
// that publishes one. Parents outside the declared scope are never queried.
func (c DMARC) inherited(ctx context.Context, h netguard.Handle, target string, obs []findings.Observation) (engine.Result, error) {
	unknown := func(reason string) (engine.Result, error) {
		return engine.Result{State: findings.Unknown, Reason: reason, Observations: obs}, nil
	}
	for _, parent := range hostname.DeclaredParents(target, c.declared) {
		qname := "_dmarc." + parent
		ans, err := c.q.Query(ctx, h, qname, "TXT")
		if err != nil {
			return engine.Result{}, err
		}
		obs = append(obs, observed("dns:"+qname+":TXT")...)
		records := dmarcRecords(ans)
		if len(records) == 0 {
			continue
		}
		if len(records) > 1 {
			return unknown("inherited_policy_invalid")
		}
		parsed, ok := parseDMARC(records[0])
		if !ok {
			return unknown("inherited_policy_invalid")
		}
		policy := parsed.p
		if parsed.sp != "" {
			policy = parsed.sp
		}
		var key, severity, title, impact, remediation string
		switch {
		case policy == "none":
			key, severity = "dmarc-inherited-monitoring-only", "medium"
			title = "Inherited DMARC policy is monitoring-only"
			impact = "The policy inherited from " + parent + " does not instruct receivers to quarantine or reject unauthenticated mail."
			remediation = "Publish a DMARC record for this name, or set sp=quarantine or sp=reject on " + parent + "."
		case parsed.t == "y":
			key, severity = "dmarc-test-mode", "low"
			title = "Inherited DMARC policy has test mode enabled (t=y)"
			impact = "Test mode makes receivers apply one level weaker enforcement than declared."
			remediation = "Remove t=y on " + parent + " once testing is complete."
		default:
			return finish(obs, nil), nil
		}
		ev, err := dnsEvidence(qname, "TXT", fmt.Sprintf("p=%s sp=%s t=%s", parsed.p, parsed.sp, parsed.t))
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(dmarcID, target, key, findings.Warning, severity, "high", title, impact,
			"Inspect the DMARC policy at "+qname+".", remediation, ev)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil
	}
	return unknown("inherited_policy_not_examined")
}

func isDMARC1(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 8 || !strings.EqualFold(s[:1], "v") {
		return false
	}
	rest, ok := strings.CutPrefix(strings.TrimLeft(s[1:], " \t"), "=")
	if !ok {
		return false
	}
	rest = strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(rest, "DMARC1") {
		return false
	}
	tail := rest[len("DMARC1"):]
	return tail == "" || tail[0] == ';' || tail[0] == ' ' || tail[0] == '\t'
}

type dmarcParsed struct {
	p, sp, t string
	hasRUA   bool
}

func parseDMARC(raw string) (dmarcParsed, bool) {
	parts, ok := splitTagValues(raw)
	if !ok {
		return dmarcParsed{}, false
	}
	var out dmarcParsed
	seen := map[string]bool{}
	for i, part := range parts {
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			return dmarcParsed{}, false
		}
		tag := strings.ToLower(strings.Trim(k, " "))
		val := strings.Trim(v, " ")
		if tag == "" || val == "" || seen[tag] {
			return dmarcParsed{}, false
		}
		seen[tag] = true
		if i == 0 && (tag != "v" || val != "DMARC1") {
			return dmarcParsed{}, false
		}
		switch tag {
		case "v":
			if val != "DMARC1" {
				return dmarcParsed{}, false
			}
		case "p":
			p := strings.ToLower(val)
			if p != "none" && p != "quarantine" && p != "reject" {
				return dmarcParsed{}, false
			}
			out.p = p
		case "sp":
			sp := strings.ToLower(val)
			if sp != "none" && sp != "quarantine" && sp != "reject" {
				return dmarcParsed{}, false
			}
			out.sp = sp
		case "t":
			t := strings.ToLower(val)
			if t != "y" && t != "n" {
				return dmarcParsed{}, false
			}
			out.t = t
		case "rua":
			out.hasRUA = true
		case "pct":
			// RFC 9989 obsoletes pct and treats it as an unknown tag.
		}
	}
	if out.p == "" {
		return dmarcParsed{}, false
	}
	return out, true
}
