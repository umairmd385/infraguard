package http

import (
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

func FuzzParseHTTPHeaders(f *testing.F) {
	f.Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains", "default-src 'self'; script-src 'nonce-abc'; frame-ancestors 'none'", "session_id=FUZZ_SECRET_VALUE; Secure; HttpOnly; SameSite=Lax")
	f.Add("X-Frame-Options ", "DENY, SAMEORIGIN", "script-src 'strict-dynamic' 'unsafe-inline'", "__Host-auth=FUZZ_SECRET_VALUE")
	f.Fuzz(func(t *testing.T, hname, hval, csp, cookie string) {
		raw := map[string][]string{
			hname:                       {hval},
			"Content-Security-Policy":   {csp},
			"Strict-Transport-Security": {hval},
			"X-Content-Type-Options":    {hval},
			"Referrer-Policy":           {hval},
			"X-Frame-Options":           {hval},
		}
		hdrs := canonicalizeHeaders(raw)
		_, _, _ = parseHSTS(hdrs["strict-transport-security"])
		_ = validXCTO(hdrs["x-content-type-options"])
		_ = validReferrerPolicy(hdrs["referrer-policy"])
		policies := splitCSPPolicies(hdrs["content-security-policy"])
		_ = inspectUnsafeCSP(policies)
		_ = hasFrameProtection(policies, hdrs["x-frame-options"])

		var found []findings.Finding
		var truncated bool
		inspectCookies([]string{cookie}, "example.com", "fuzz", time.Unix(0, 0).UTC(), &found, &truncated)
		for _, fd := range found {
			for _, ev := range fd.Evidence {
				for _, v := range ev.Data {
					if strings.Contains(v, "FUZZ_SECRET_VALUE") {
						t.Fatalf("cookie secret leaked into evidence: %+v", ev.Data)
					}
				}
			}
		}
	})
}
