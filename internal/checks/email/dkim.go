package email

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const dkimID = "email.dkim"

// DKIM inspects declared DKIM selector public keys without enumerating or
// querying undeclared selectors.
type DKIM struct {
	q         Querier
	selectors map[string][]string
}

// NewDKIM constructs the email.dkim check with a copy of configured selectors.
func NewDKIM(q Querier, selectors map[string][]string) DKIM {
	copied := make(map[string][]string, len(selectors))
	for k, v := range selectors {
		copied[k] = slices.Clone(v)
	}
	return DKIM{q: q, selectors: copied}
}

func (DKIM) Version() string { return version }

func (c DKIM) Operations(target string) []string {
	sels := c.selectorsFor(target)
	if len(sels) == 0 {
		// Guard.Issue rejects empty operation lists; permit-only baseline op lets Run report N/A.
		return []string{"dns:" + target + ":TXT"}
	}
	ops := make([]string, len(sels))
	for i, s := range sels {
		ops[i] = "dns:" + s + "._domainkey." + target + ":TXT"
	}
	return ops
}

func (c DKIM) selectorsFor(target string) []string {
	raw := c.selectors[target]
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

func (c DKIM) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	sels := c.selectorsFor(target)
	if len(sels) == 0 {
		return engine.Result{State: findings.NotApplicable, Reason: "no_dkim_selectors_declared"}, nil
	}

	var obs []findings.Observation
	var found []findings.Finding
	for _, sel := range sels {
		qname := sel + "._domainkey." + target
		ans, err := c.q.Query(ctx, h, qname, "TXT")
		if err != nil {
			return engine.Result{}, err
		}
		obs = append(obs, findings.Observation{ID: "dns:" + qname + ":TXT", Status: findings.Observed})

		if ans.Outcome != "answer" || len(ans.Records) == 0 {
			ev, err := dnsEvidence(qname, "TXT", "missing")
			if err != nil {
				return engine.Result{}, err
			}
			f, err := makeFinding(dkimID, target, "dkim-missing:"+sel, findings.Fail, "medium", "high",
				"Declared DKIM selector has no TXT record",
				"Configured DKIM selector "+sel+" does not publish a DKIM public key record at "+qname+".",
				"Query TXT records at "+qname+".",
				"Publish the active DKIM key for selector "+sel+" or remove stale selectors from scope.dkim_selectors.",
				ev)
			if err != nil {
				return engine.Result{}, err
			}
			found = append(found, f)
			continue
		}

		f, ok, err := inspectDKIMRecord(target, sel, qname, ans.Records)
		if err != nil {
			return engine.Result{}, err
		}
		if !ok {
			found = append(found, f)
		}
		restricted, err := dkimRestrictions(target, sel, qname, ans.Records)
		if err != nil {
			return engine.Result{}, err
		}
		found = append(found, restricted...)
	}

	return finish(obs, found), nil
}

// dkimRestrictions reports tags that stop verifiers using a published key.
// They are separate findings so that excepting a key problem does not hide them.
func dkimRestrictions(target, sel, qname string, records []netguard.Record) ([]findings.Finding, error) {
	if len(records) != 1 {
		return nil, nil
	}
	tags, ok := parseDKIMTags(records[0].Value)
	if !ok || tags["p"] == "" {
		return nil, nil
	}
	var out []findings.Finding
	for _, r := range []struct {
		tag, key, title, impact, rem string
		accepted                     []string
	}{
		{"h", "dkim-hash-unusable", "DKIM key does not allow SHA-256",
			"Verifiers accept only the hashes listed in h=, and RFC 8301 forbids signing with SHA-1, so signatures under this key cannot pass.",
			"Remove the h= tag or include sha256 in it.", []string{"sha256"}},
		{"s", "dkim-service-mismatch", "DKIM key is not usable for email",
			"Verifiers ignore a key whose s= tag lists neither email nor *.",
			"Remove the s= tag or include email in it.", []string{"email", "*"}},
	} {
		list, present := tags[r.tag]
		if !present || slices.ContainsFunc(strings.Split(list, ":"), func(v string) bool {
			return slices.Contains(r.accepted, strings.Trim(v, " "))
		}) {
			continue
		}
		ev, err := dnsEvidence(qname, "TXT", r.tag+"="+list)
		if err != nil {
			return nil, err
		}
		f, err := makeFinding(dkimID, target, r.key+":"+sel, findings.Fail, "medium", "high", r.title, r.impact,
			"Inspect the "+r.tag+"= tag at "+qname+".", r.rem, ev)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func inspectDKIMRecord(target, sel, qname string, records []netguard.Record) (findings.Finding, bool, error) {
	if len(records) != 1 {
		ev, err := dnsEvidence(qname, "TXT", fmt.Sprintf("record_count=%d", len(records)))
		if err != nil {
			return findings.Finding{}, false, err
		}
		f, err := makeFinding(dkimID, target, "dkim-invalid-key:"+sel, findings.Fail, "medium", "high",
			"Multiple TXT records at DKIM selector",
			"RFC 6376 expects a single DKIM TXT record at a selector name.",
			"Inspect TXT records at "+qname+".",
			"Keep exactly one valid DKIM TXT record at "+qname+".",
			ev)
		return f, false, err
	}

	tags, ok := parseDKIMTags(records[0].Value)
	if !ok {
		ev, err := dnsEvidence(qname, "TXT", "malformed_dkim_tags")
		if err != nil {
			return findings.Finding{}, false, err
		}
		f, err := makeFinding(dkimID, target, "dkim-invalid-key:"+sel, findings.Fail, "medium", "high",
			"Malformed DKIM record syntax",
			"The DKIM record at "+qname+" fails RFC 6376 tag/value validation.",
			"Inspect the DKIM TXT record at "+qname+".",
			"Publish a valid RFC 6376 DKIM TXT record.",
			ev)
		return f, false, err
	}

	pVal, hasP := tags["p"]
	if !hasP {
		ev, err := dnsEvidence(qname, "TXT", "missing_p_tag")
		if err != nil {
			return findings.Finding{}, false, err
		}
		f, err := makeFinding(dkimID, target, "dkim-invalid-key:"+sel, findings.Fail, "medium", "high",
			"DKIM record missing p= public key tag",
			"A DKIM record without a p= tag cannot be used for signature verification.",
			"Inspect the DKIM TXT record at "+qname+".",
			"Include a valid p= public key in the DKIM record.",
			ev)
		return f, false, err
	}

	if pVal == "" {
		ev, err := dnsEvidence(qname, "TXT", "k="+tags["k"]+" p=empty")
		if err != nil {
			return findings.Finding{}, false, err
		}
		f, err := makeFinding(dkimID, target, "dkim-selector-revoked:"+sel, findings.Warning, "low", "high",
			"DKIM selector is revoked (empty p=)",
			"An empty p= tag revokes the DKIM selector so it can no longer verify signatures; if still listed as active, signing or configuration may be stale.",
			"Confirm whether selector "+sel+" is intentionally retired.",
			"Remove retired selectors from configuration or publish a replacement key.",
			ev)
		return f, false, err
	}

	alg := strings.ToLower(tags["k"])
	if alg == "" {
		alg = "rsa"
	}
	der, err := base64.StdEncoding.DecodeString(stripSpace(pVal))
	if err != nil {
		ev, err := dnsEvidence(qname, "TXT", "k="+alg+" invalid_base64")
		if err != nil {
			return findings.Finding{}, false, err
		}
		f, err := makeFinding(dkimID, target, "dkim-invalid-key:"+sel, findings.Fail, "medium", "high",
			"DKIM public key has invalid base64 encoding",
			"Verifiers cannot decode the DKIM p= key material.",
			"Decode the p= value at "+qname+".",
			"Re-publish a valid base64-encoded DKIM public key.",
			ev)
		return f, false, err
	}

	switch alg {
	case "rsa":
		pubAny, err := x509.ParsePKIXPublicKey(der)
		rsaPub, isRSA := pubAny.(*rsa.PublicKey)
		if err != nil || !isRSA {
			ev, err := dnsEvidence(qname, "TXT", "k=rsa invalid_spki")
			if err != nil {
				return findings.Finding{}, false, err
			}
			f, err := makeFinding(dkimID, target, "dkim-invalid-key:"+sel, findings.Fail, "medium", "high",
				"DKIM RSA public key is invalid or wrong algorithm",
				"The decoded p= bytes are not a valid RSA SubjectPublicKeyInfo.",
				"Inspect the RSA public key at "+qname+".",
				"Publish a valid 2048-bit or larger RSA SubjectPublicKeyInfo key.",
				ev)
			return f, false, err
		}
		bits := rsaPub.N.BitLen()
		ev, err := dnsEvidence(qname, "TXT", fmt.Sprintf("k=rsa bits=%d", bits))
		if err != nil {
			return findings.Finding{}, false, err
		}
		if bits < 1024 {
			f, err := makeFinding(dkimID, target, "dkim-weak-key:"+sel, findings.Fail, "high", "high",
				fmt.Sprintf("DKIM RSA key is critically weak (%d bits)", bits),
				"RFC 8301 prohibits DKIM RSA keys shorter than 1024 bits because they can be factored.",
				"Inspect the key length at "+qname+".",
				"Rotate to a 2048-bit or larger RSA DKIM key.",
				ev)
			return f, false, err
		}
		if bits < 2048 {
			f, err := makeFinding(dkimID, target, "dkim-short-key:"+sel, findings.Warning, "medium", "high",
				fmt.Sprintf("DKIM RSA key is shorter than recommended (%d bits)", bits),
				"RFC 8301 recommends 2048-bit RSA keys for DKIM; 1024-bit keys provide reduced security margin.",
				"Inspect the key length at "+qname+".",
				"Upgrade the DKIM key to 2048 bits or larger.",
				ev)
			return f, false, err
		}
		return findings.Finding{}, true, nil

	case "ed25519":
		// The raw key only: a SubjectPublicKeyInfo wrapper is not verifiable.
		if len(der) != ed25519.PublicKeySize {
			ev, err := dnsEvidence(qname, "TXT", fmt.Sprintf("k=ed25519 invalid_len=%d", len(der)))
			if err != nil {
				return findings.Finding{}, false, err
			}
			f, err := makeFinding(dkimID, target, "dkim-invalid-key:"+sel, findings.Fail, "medium", "high",
				"DKIM Ed25519 public key is invalid",
				"RFC 8463 requires a 32-byte Ed25519 public key for k=ed25519.",
				"Inspect the Ed25519 key at "+qname+".",
				"Publish a valid 32-byte Ed25519 public key.",
				ev)
			return f, false, err
		}
		return findings.Finding{}, true, nil

	default:
		ev, err := dnsEvidence(qname, "TXT", "k="+alg)
		if err != nil {
			return findings.Finding{}, false, err
		}
		f, err := makeFinding(dkimID, target, "dkim-invalid-key:"+sel, findings.Fail, "medium", "high",
			"Unsupported DKIM key algorithm",
			"The DKIM record declares an unknown or unsupported k= key algorithm.",
			"Inspect k= at "+qname+".",
			"Use k=rsa (2048+ bits) or k=ed25519.",
			ev)
		return f, false, err
	}
}

// unfold turns the folding whitespace RFC 6376 allows into plain spaces.
var unfold = strings.NewReplacer("\r\n ", " ", "\r\n\t", " ", "\t", " ")

func parseDKIMTags(raw string) (map[string]string, bool) {
	raw = unfold.Replace(raw)
	if hasControlChar(raw) {
		return nil, false
	}
	out := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		part = strings.Trim(part, " ")
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			return nil, false
		}
		tag := strings.Trim(k, " ")
		if tag == "" || !validTagName(tag) {
			return nil, false
		}
		if _, dup := out[tag]; dup {
			return nil, false
		}
		out[tag] = strings.Trim(v, " ")
	}
	if v, hasV := out["v"]; hasV && v != "DKIM1" {
		return nil, false
	}
	return out, len(out) > 0
}

func validTagName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func stripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}
