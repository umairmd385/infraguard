package http

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const responseCheckID = "http.response"

const minHSTSMaxAge = 15552000 // 180 days in seconds

var (
	serverVersionRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9._-]*/[0-9][A-Za-z0-9._-]*`)
	validReferrers  = map[string]bool{
		"no-referrer":                     true,
		"no-referrer-when-downgrade":      true,
		"origin":                          true,
		"origin-when-cross-origin":        true,
		"same-origin":                     true,
		"strict-origin":                   true,
		"strict-origin-when-cross-origin": true,
		"unsafe-url":                      true,
	}
	debugHeaderExact = map[string]bool{
		"x-debug":             true,
		"x-debug-token":       true,
		"x-debug-token-link":  true,
		"x-runtime":           true,
		"x-aspnet-version":    true,
		"x-aspnetmvc-version": true,
		"x-sourcefiles":       true,
		"x-profiler":          true,
		"x-trace-id":          true,
	}
)

// Response inspects HTTP response headers returned by one GET / over verified TLS.
type Response struct{ g Getter }

// NewResponse constructs the http.response check.
func NewResponse(g Getter) Response { return Response{g: g} }

func (Response) Version() string { return version }
func (Response) Operations(target string) []string {
	return []string{"dns:" + target + ":A", "dns:" + target + ":AAAA", "tcp:443", "tls", "http:GET"}
}

func (c Response) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.g == nil {
		return engine.Result{}, errors.New("http getter unavailable")
	}
	res, err := c.g.Resolve(ctx, h)
	if err != nil {
		return engine.Result{}, err
	}
	if len(res.Blocked) > 0 {
		return engine.Result{}, netguard.ErrBlocked
	}
	if len(res.Addresses) == 0 {
		return engine.Result{}, netguard.ErrConnect
	}

	addr := res.Addresses[0]
	totalAddrs := len(res.Addresses)
	resp, err := c.g.Get(ctx, h, addr)
	if err != nil {
		return engine.Result{}, err
	}
	obs := []findings.Observation{{ID: "http:" + addr.String(), Status: findings.Observed}}
	now := time.Now().UTC()
	scopeNote := fmt.Sprintf("Endpoint %s (1 of %d resolved addresses sampled); status %d (%s).", addr.String(), totalAddrs, resp.Status, resp.Proto)

	headers := canonicalizeHeaders(resp.Header)
	truncated := false
	headerEv := func(name, val string) (findings.Evidence, error) {
		ev, err := findings.NewEvidence("http_header", map[string]string{
			"name":   name,
			"value":  val,
			"status": strconv.Itoa(resp.Status),
			"method": "GET",
			"path":   "/",
		}, now)
		if err != nil {
			return findings.Evidence{}, err
		}
		if ev.Truncated || len(val) >= findings.MaxEvidence {
			truncated = true
		}
		return ev, nil
	}

	var found []findings.Finding
	addHeaderFinding := func(key string, state findings.State, sev, conf, title, impact, verify, rem, hname, hval string) error {
		ev, err := headerEv(hname, hval)
		if err != nil {
			return err
		}
		f, err := makeFinding(responseCheckID, target, key, state, sev, conf, title, impact, verify+" "+scopeNote, rem, ev)
		if err != nil {
			return err
		}
		found = append(found, f)
		return nil
	}

	// 1. Redirect downgrade (only on 3xx responses per IG-M2P-R2-04).
	if resp.Status >= 300 && resp.Status < 400 {
		for _, loc := range headers["location"] {
			u, perr := url.Parse(strings.TrimSpace(loc))
			if perr != nil || u.Scheme == "" {
				continue // relative redirects are valid and never downgrades
			}
			sanitized := sanitizeRedirect(u)
			if strings.EqualFold(u.Scheme, "http") {
				if err := addHeaderFinding("redirect-downgrade", findings.Fail, "medium", "high",
					"HTTPS response redirects to unencrypted HTTP",
					"An HTTPS-to-HTTP redirect exposes subsequent requests to interception and tampering.",
					"Location header specifies an insecure http target ("+sanitized+").",
					"Redirect only to https:// destinations.",
					"Location", sanitized); err != nil {
					return engine.Result{}, err
				}
				break
			}
			if _, err := headerEv("Location", sanitized); err != nil {
				return engine.Result{}, err
			}
		}
	}

	// 2. HSTS (Strict-Transport-Security).
	hstsVals := headers["strict-transport-security"]
	if len(hstsVals) == 0 {
		if err := addHeaderFinding("hsts-missing", findings.Warning, "medium", "high",
			"Strict-Transport-Security header is missing",
			"Without HSTS, browsers may permit initial unencrypted HTTP connections vulnerable to downgrade attacks.",
			"Response omitted a valid Strict-Transport-Security header.",
			"Send Strict-Transport-Security with max-age>=15552000 and includeSubDomains.",
			"Strict-Transport-Security", "absent"); err != nil {
			return engine.Result{}, err
		}
	} else {
		joined := strings.Join(hstsVals, "; ")
		ev, err := headerEv("Strict-Transport-Security", joined)
		if err != nil {
			return engine.Result{}, err
		}
		maxAge, includeSub, ok := parseHSTS(hstsVals)
		switch {
		case !ok:
			f, err := makeFinding(responseCheckID, target, "hsts-weak", findings.Warning, "low", "high",
				"Strict-Transport-Security header is malformed",
				"Browsers ignore malformed or conflicting HSTS directives, leaving the control unenforced.",
				"Strict-Transport-Security header could not be parsed unambiguously. "+scopeNote,
				"Send a single valid Strict-Transport-Security header such as max-age=31536000; includeSubDomains.", ev)
			if err != nil {
				return engine.Result{}, err
			}
			found = append(found, f)
		case maxAge < minHSTSMaxAge:
			f, err := makeFinding(responseCheckID, target, "hsts-weak", findings.Warning, "low", "high",
				"Strict-Transport-Security max-age is below 180 days",
				"Short HSTS caching leaves users unprotected after brief inactivity.",
				fmt.Sprintf("Strict-Transport-Security max-age=%d is below %d seconds. %s", maxAge, minHSTSMaxAge, scopeNote),
				"Set max-age to at least 15552000 seconds (31536000 recommended).", ev)
			if err != nil {
				return engine.Result{}, err
			}
			found = append(found, f)
		case !includeSub:
			f, err := makeFinding(responseCheckID, target, "hsts-no-subdomains", findings.Warning, "info", "high",
				"Strict-Transport-Security omits includeSubDomains",
				"Subdomains remain exposed to HTTP downgrade and cookie-injection risks.",
				"Strict-Transport-Security specifies sufficient max-age without includeSubDomains. "+scopeNote,
				"Add includeSubDomains to Strict-Transport-Security once subdomains support HTTPS.", ev)
			if err != nil {
				return engine.Result{}, err
			}
			found = append(found, f)
		}
	}

	// 3. X-Content-Type-Options.
	xctoVals := headers["x-content-type-options"]
	if len(xctoVals) > 0 {
		if _, err := headerEv("X-Content-Type-Options", strings.Join(xctoVals, ", ")); err != nil {
			return engine.Result{}, err
		}
	}
	if !validXCTO(xctoVals) {
		val := "absent"
		if len(xctoVals) > 0 {
			val = strings.Join(xctoVals, ", ")
		}
		if err := addHeaderFinding("xcto-missing", findings.Warning, "low", "high",
			"X-Content-Type-Options nosniff is missing or invalid",
			"Without nosniff, browsers may MIME-sniff responses into executable script or HTML contexts.",
			"Response did not provide an unambiguous X-Content-Type-Options: nosniff header.",
			"Send X-Content-Type-Options: nosniff.",
			"X-Content-Type-Options", val); err != nil {
			return engine.Result{}, err
		}
	}

	// 4. Referrer-Policy.
	rpVals := headers["referrer-policy"]
	if len(rpVals) > 0 {
		if _, err := headerEv("Referrer-Policy", strings.Join(rpVals, ", ")); err != nil {
			return engine.Result{}, err
		}
	}
	if !validReferrerPolicy(rpVals) {
		val := "absent"
		if len(rpVals) > 0 {
			val = strings.Join(rpVals, ", ")
		}
		if err := addHeaderFinding("referrer-policy-missing", findings.Warning, "low", "high",
			"Referrer-Policy header is missing or invalid",
			"Without an explicit Referrer-Policy, full path information may leak to third-party origins.",
			"Response lacked a valid Referrer-Policy directive.",
			"Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
			"Referrer-Policy", val); err != nil {
			return engine.Result{}, err
		}
	}

	if lastReferrerPolicy(rpVals) == "unsafe-url" {
		if err := addHeaderFinding("referrer-policy-unsafe", findings.Warning, "low", "high",
			"Referrer-Policy sends full URLs to other sites",
			"unsafe-url leaks paths and query strings to every origin, including over unencrypted HTTP.",
			"The effective Referrer-Policy is unsafe-url.",
			"Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
			"Referrer-Policy", strings.Join(rpVals, ", ")); err != nil {
			return engine.Result{}, err
		}
	}

	// 5. HTML-only controls: CSP and framing protection (IG-M2P-R2-04).
	if isHTML(headers["content-type"]) {
		cspVals := headers["content-security-policy"]
		policies := splitCSPPolicies(cspVals)
		if len(policies) == 0 {
			if err := addHeaderFinding("csp-missing", findings.Warning, "low", "high",
				"Enforced Content-Security-Policy header is missing",
				"HTML responses without an enforced CSP lack defense-in-depth against script injection.",
				"No enforced Content-Security-Policy header was present on this text/html response.",
				"Deploy an enforced Content-Security-Policy restricting script execution and framing.",
				"Content-Security-Policy", "absent"); err != nil {
				return engine.Result{}, err
			}
		} else {
			rawCSP := strings.Join(cspVals, ", ")
			ev, err := headerEv("Content-Security-Policy", rawCSP)
			if err != nil {
				return engine.Result{}, err
			}
			if reasons := inspectUnsafeCSP(policies); len(reasons) > 0 {
				f, err := makeFinding(responseCheckID, target, "csp-unsafe", findings.Warning, "medium", "medium",
					"Content-Security-Policy permits unsafe script execution",
					"Permissive script directives weaken XSS protection even when CSP is enabled.",
					"Enforced CSP allows "+strings.Join(reasons, "; ")+". "+scopeNote,
					"Remove 'unsafe-inline', 'unsafe-eval', '*', and data: from script-src or gate inline scripts with cryptographic nonces/hashes.", ev)
				if err != nil {
					return engine.Result{}, err
				}
				found = append(found, f)
			}
		}

		xfoVals := headers["x-frame-options"]
		if len(xfoVals) > 0 {
			if _, err := headerEv("X-Frame-Options", strings.Join(xfoVals, ", ")); err != nil {
				return engine.Result{}, err
			}
		}
		if !hasFrameProtection(policies, xfoVals) {
			if err := addHeaderFinding("framing-unprotected", findings.Warning, "low", "high",
				"HTML response lacks valid framing protection",
				"Pages without frame-ancestors or X-Frame-Options can be embedded in cross-origin frames for clickjacking.",
				"Neither a protective CSP frame-ancestors directive nor an unambiguous X-Frame-Options (DENY/SAMEORIGIN) header was present.",
				"Set Content-Security-Policy frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY/SAMEORIGIN.",
				"X-Frame-Options", "absent"); err != nil {
				return engine.Result{}, err
			}
		}
	}

	// 6. Server / version disclosure (single finding per check run so Supervisor fingerprint stays unique).
	var disclosedTokens []string
	var firstDisclosedName, firstDisclosedTok string
	for _, hname := range []string{"Server", "X-Powered-By"} {
		for _, v := range headers[strings.ToLower(hname)] {
			if tok := serverVersionRe.FindString(v); tok != "" {
				if firstDisclosedName == "" {
					firstDisclosedName, firstDisclosedTok = hname, tok
				}
				disclosedTokens = append(disclosedTokens, hname+": "+tok)
				break
			}
		}
	}
	if len(disclosedTokens) > 0 {
		if err := addHeaderFinding("disclosure-server-version", findings.Warning, "info", "medium",
			"Response discloses server or runtime software version",
			"Detailed product version headers aid automated fingerprinting of known software vulnerabilities.",
			fmt.Sprintf("Response disclosed versioned server/runtime tokens (%s).", strings.Join(disclosedTokens, ", ")),
			"Strip or generalize Server and X-Powered-By headers in production responses.",
			firstDisclosedName, firstDisclosedTok); err != nil {
			return engine.Result{}, err
		}
	}

	// 7. Debug headers (sorted header names; values never stored so secrets cannot leak).
	var debugNames []string
	for rawKey := range resp.Header {
		if key, ok := validHeaderName(rawKey); ok && isDebugHeader(key) {
			debugNames = append(debugNames, rawKey)
		}
	}
	if len(debugNames) > 0 {
		slices.Sort(debugNames)
		if err := addHeaderFinding("disclosure-debug", findings.Warning, "low", "medium",
			"Response exposes a debug header",
			"Debug headers can expose internal trace identifiers or diagnostic state.",
			fmt.Sprintf("Response included debug header(s) %s (values omitted).", strings.Join(debugNames, ", ")),
			"Disable diagnostic and profiler headers in production responses.",
			debugNames[0], "[present]"); err != nil {
			return engine.Result{}, err
		}
	}

	// 8. Security-relevant cookies (Set-Cookie values never captured; Cookie Attributes evidence only).
	inspectCookies(headers["set-cookie"], target, scopeNote, now, &found, &truncated)

	return finish(obs, found, truncated), nil
}

func validHeaderName(name string) (string, bool) {
	if name == "" {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(c)) {
			return "", false
		}
	}
	return strings.ToLower(name), true
}

func hasCtrl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\t' || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func canonicalizeHeaders(raw map[string][]string) map[string][]string {
	out := make(map[string][]string, len(raw))
	for k, vals := range raw {
		lk, ok := validHeaderName(k)
		if !ok {
			continue
		}
		for _, v := range vals {
			if hasCtrl(v) {
				continue
			}
			out[lk] = append(out[lk], strings.TrimSpace(v))
		}
	}
	return out
}

func sanitizeRedirect(u *url.URL) string {
	host := u.Hostname()
	if host == "" {
		return u.Scheme + "://[invalid]"
	}
	if p := u.Port(); p != "" {
		return strings.ToLower(u.Scheme) + "://" + host + ":" + p
	}
	return strings.ToLower(u.Scheme) + "://" + host
}

func isHTML(ctVals []string) bool {
	if len(ctVals) == 0 {
		return false
	}
	media, _, _ := strings.Cut(ctVals[0], ";")
	return strings.EqualFold(strings.TrimSpace(media), "text/html")
}

func parseHSTS(vals []string) (maxAge int64, includeSub bool, ok bool) {
	if len(vals) == 0 {
		return 0, false, false
	}
	// Multiple conflicting HSTS headers cannot unambiguously validate.
	for i := 1; i < len(vals); i++ {
		if !strings.EqualFold(vals[i], vals[0]) {
			return 0, false, false
		}
	}
	seenMaxAge := false
	for _, part := range strings.Split(vals[0], ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, hasEq := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "max-age":
			if !hasEq || seenMaxAge {
				return 0, false, false
			}
			val = strings.TrimSpace(val)
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1] // an unmatched quote fails the digit test
			}
			if val == "" {
				return 0, false, false
			}
			for i := 0; i < len(val); i++ {
				if val[i] < '0' || val[i] > '9' {
					return 0, false, false
				}
			}
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return 0, false, false
			}
			seenMaxAge = true
			maxAge = n
		case "includesubdomains":
			if hasEq {
				return 0, false, false
			}
			includeSub = true
		case "preload":
			if hasEq {
				return 0, false, false
			}
		default:
			if name == "" || strings.ContainsAny(name, " \t") {
				return 0, false, false
			}
		}
	}
	return maxAge, includeSub, seenMaxAge
}

func validXCTO(vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	seen := false
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				return false
			}
			if !strings.EqualFold(tok, "nosniff") {
				return false
			}
			seen = true
		}
	}
	return seen
}

func validReferrerPolicy(vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	validAny := false
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok == "" || !validReferrers[tok] {
				return false
			}
			validAny = true
		}
	}
	return validAny
}

// lastReferrerPolicy is the policy browsers apply: the last one they recognise.
func lastReferrerPolicy(vals []string) (last string) {
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.ToLower(strings.TrimSpace(tok)); validReferrers[tok] {
				last = tok
			}
		}
	}
	return last
}

// anyHostSource reports a source matching every host, such as https://* or *:*.
var anyHostSource = regexp.MustCompile(`^(https?://)?\*(:(\*|[0-9]+))?(/.*)?$`)

type cspPolicy map[string][]string

func splitCSPPolicies(vals []string) []cspPolicy {
	var policies []cspPolicy
	for _, header := range vals {
		for _, rawPolicy := range strings.Split(header, ",") {
			rawPolicy = strings.TrimSpace(rawPolicy)
			if rawPolicy == "" {
				continue
			}
			pol := cspPolicy{}
			for _, dir := range strings.Split(rawPolicy, ";") {
				fields := strings.Fields(dir)
				if len(fields) == 0 {
					continue
				}
				name := strings.ToLower(fields[0])
				if _, exists := pol[name]; exists {
					continue // CSP Level 3: first directive wins within a policy
				}
				pol[name] = fields[1:]
			}
			if len(pol) > 0 {
				policies = append(policies, pol)
			}
		}
	}
	return policies
}

func hasNonceOrHash(tokens []string) bool {
	for _, raw := range tokens {
		tok := strings.ToLower(raw)
		if len(tok) < 2 || !strings.HasPrefix(tok, "'") || !strings.HasSuffix(tok, "'") {
			continue
		}
		inner := tok[1 : len(tok)-1]
		for _, prefix := range []string{"nonce-", "sha256-", "sha384-", "sha512-"} {
			if strings.HasPrefix(inner, prefix) && len(inner) > len(prefix) {
				return true
			}
		}
	}
	return false
}

func inspectUnsafeCSP(policies []cspPolicy) []string {
	var reasons []string
	seenReason := map[string]bool{}
	add := func(r string) {
		if !seenReason[r] {
			seenReason[r] = true
			reasons = append(reasons, r)
		}
	}
	hasScriptConstraint := false
	for _, pol := range policies {
		dirName := "script-src"
		tokens, ok := pol["script-src"]
		if !ok {
			dirName = "default-src"
			tokens, ok = pol["default-src"]
		}
		if !ok {
			continue
		}
		hasScriptConstraint = true
		nonceOrHash := hasNonceOrHash(tokens)
		for _, raw := range tokens {
			tok := strings.ToLower(raw)
			switch tok {
			case "'unsafe-eval'":
				add(dirName + " 'unsafe-eval'")
			case "*":
				add(dirName + " '*'")
			case "data:":
				add(dirName + " data:")
			case "http:", "https:":
				// 'strict-dynamic' makes browsers ignore scheme sources.
				if !slices.ContainsFunc(tokens, func(t string) bool { return strings.EqualFold(t, "'strict-dynamic'") }) {
					add(dirName + " " + tok)
				}
			case "'unsafe-inline'":
				// IG-M2P-R2-04: 'strict-dynamic' alone never suppresses 'unsafe-inline'; only nonce/hash does.
				if !nonceOrHash {
					add(dirName + " 'unsafe-inline'")
				}
			default:
				// 'strict-dynamic' makes browsers ignore host sources too.
				if anyHostSource.MatchString(tok) && !slices.ContainsFunc(tokens, func(t string) bool { return strings.EqualFold(t, "'strict-dynamic'") }) {
					add(dirName + " " + tok)
				}
			}
		}
	}
	for _, pol := range policies {
		for _, dir := range []string{"script-src-elem", "script-src-attr"} {
			tokens := pol[dir]
			nonceOrHash := hasNonceOrHash(tokens)
			for _, raw := range tokens {
				switch tok := strings.ToLower(raw); tok {
				case "*", "data:", "http:", "https:", "'unsafe-eval'":
					add(dir + " " + tok)
				case "'unsafe-inline'":
					if !nonceOrHash {
						add(dir + " 'unsafe-inline'")
					}
				default:
					if anyHostSource.MatchString(tok) {
						add(dir + " " + tok)
					}
				}
			}
		}
	}
	if !hasScriptConstraint && len(policies) > 0 {
		add("no script-src or default-src fallback")
	}
	return reasons
}

func hasFrameProtection(policies []cspPolicy, xfoVals []string) bool {
	declared := false
	for _, pol := range policies {
		anc, ok := pol["frame-ancestors"]
		if !ok || len(anc) == 0 {
			continue
		}
		declared = true
		protective := true
		for _, src := range anc {
			low := strings.ToLower(src)
			if low == "http:" || low == "https:" || anyHostSource.MatchString(low) {
				protective = false
				break
			}
		}
		if protective {
			return true
		}
	}
	// Browsers ignore X-Frame-Options once frame-ancestors is declared.
	if declared || len(xfoVals) == 0 {
		return false
	}
	var chosen string
	for _, v := range xfoVals {
		for _, tok := range strings.Split(v, ",") {
			d := strings.ToUpper(strings.TrimSpace(tok))
			if d != "DENY" && d != "SAMEORIGIN" {
				return false
			}
			if chosen != "" && chosen != d {
				return false
			}
			chosen = d
		}
	}
	return chosen != ""
}

func isDebugHeader(lower string) bool {
	if debugHeaderExact[lower] {
		return true
	}
	return strings.HasPrefix(lower, "x-debug-") || strings.HasPrefix(lower, "x-profiler-")
}

func isSensitiveCookieName(name string) bool {
	if strings.HasPrefix(name, "__Host-") || strings.HasPrefix(name, "__Secure-") {
		return true
	}
	low := strings.ToLower(name)
	for _, pat := range []string{"session", "sess", "sid", "auth", "token", "jwt", "sso", "login"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func inspectCookies(rawCookies []string, target, scopeNote string, now time.Time, found *[]findings.Finding, truncated *bool) {
	type bucket struct {
		names []string
		ev    []findings.Evidence
	}
	noSecure, noHTTPOnly, noSameSite := &bucket{}, &bucket{}, &bucket{}
	record := func(b *bucket, cname string, ev findings.Evidence) {
		b.names = append(b.names, cname)
		if len(b.ev) < 8 {
			b.ev = append(b.ev, ev)
		}
	}

	for _, raw := range rawCookies {
		if hasCtrl(raw) {
			continue
		}
		parts := strings.Split(raw, ";")
		nv := strings.TrimSpace(parts[0])
		cname, _, hasEq := strings.Cut(nv, "=")
		cname = strings.TrimSpace(cname)
		if !hasEq || cname == "" || !isSensitiveCookieName(cname) {
			continue
		}
		if len(raw) >= findings.MaxEvidence {
			*truncated = true
		}
		var secure, httpOnly bool
		var sameSite, domain, path, expires string
		for _, attr := range parts[1:] {
			attr = strings.TrimSpace(attr)
			if attr == "" {
				continue
			}
			k, v, _ := strings.Cut(attr, "=")
			kl := strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			switch kl {
			case "secure":
				secure = true
			case "httponly":
				httpOnly = true
			case "samesite":
				vl := strings.ToLower(v)
				if vl == "strict" || vl == "lax" || vl == "none" {
					sameSite = vl
				}
			case "domain":
				domain = v
			case "path":
				path = v
			case "expires":
				expires = v
			}
		}
		ev, err := findings.NewEvidence("cookie_attributes", map[string]string{
			"name":     cname,
			"secure":   strconv.FormatBool(secure),
			"httponly": strconv.FormatBool(httpOnly),
			"samesite": sameSite,
			"domain":   domain,
			"path":     path,
			"expires":  expires,
		}, now)
		if err != nil {
			*truncated = true
			continue
		}
		if ev.Truncated {
			*truncated = true
		}
		if !secure {
			record(noSecure, cname, ev)
		}
		if !httpOnly {
			record(noHTTPOnly, cname, ev)
		}
		if sameSite == "" {
			record(noSameSite, cname, ev)
		}
	}

	if len(noSecure.names) > 0 {
		if f, err := makeFinding(responseCheckID, target, "cookie-no-secure", findings.Warning, "medium", "high",
			"Security-sensitive cookie lacks Secure attribute",
			"Cookies without Secure may be transmitted over plaintext HTTP requests.",
			fmt.Sprintf("Cookie(s) %s omit the Secure attribute. %s", strings.Join(noSecure.names, ", "), scopeNote),
			"Set the Secure attribute on all authentication and session cookies.", noSecure.ev...); err == nil {
			*found = append(*found, f)
		}
	}
	if len(noHTTPOnly.names) > 0 {
		if f, err := makeFinding(responseCheckID, target, "cookie-no-httponly", findings.Warning, "low", "high",
			"Security-sensitive cookie lacks HttpOnly attribute",
			"Cookies without HttpOnly can be read from document.cookie during XSS.",
			fmt.Sprintf("Cookie(s) %s omit the HttpOnly attribute. %s", strings.Join(noHTTPOnly.names, ", "), scopeNote),
			"Set HttpOnly on session and authentication cookies unless JavaScript access is explicitly required.", noHTTPOnly.ev...); err == nil {
			*found = append(*found, f)
		}
	}
	if len(noSameSite.names) > 0 {
		if f, err := makeFinding(responseCheckID, target, "cookie-no-samesite", findings.Warning, "low", "medium",
			"Security-sensitive cookie lacks valid SameSite attribute",
			"Cookies without SameSite rely on browser defaults and may be attached to cross-site requests.",
			fmt.Sprintf("Cookie(s) %s omit a valid SameSite attribute. %s", strings.Join(noSameSite.names, ", "), scopeNote),
			"Set SameSite=Lax or SameSite=Strict (or SameSite=None; Secure when cross-site embedding is required).", noSameSite.ev...); err == nil {
			*found = append(*found, f)
		}
	}
}
