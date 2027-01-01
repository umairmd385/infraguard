package cli

import (
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
)

// ProtocolChecks describes existing executable check IDs. Individual findings
// within each check retain their own keys and may have different severities.
var protocolChecks = []struct {
	id, provider, title, evidence, remediation, reference, limitations string
}{
	{"dns.resolution", "dns", "Address resolution", "A and AAAA responses and alias chain", "Review intended DNS records and remove stale aliases.", "RFC 1034, RFC 1035", "An unresolved alias does not establish takeover."},
	{"dns.zone", "dns", "Zone configuration", "NS and SOA responses", "Review authoritative delegation and zone configuration.", "RFC 1034", "Only the queried name is observed."},
	{"dns.caa", "dns", "Certificate authority authorization", "CAA responses along the permitted name chain", "Publish appropriate CAA records for authorized issuers.", "RFC 8659", "Issuance policy can depend on inherited records."},
	{"dns.dnssec", "dns", "DNSSEC configuration", "DS and DNSKEY responses", "Review delegation and DNSSEC signing with the DNS operator.", "RFC 4033", "Observed records alone do not prove a validating chain."},
	{"email.mx", "email", "Mail exchange records", "MX response", "Review intended inbound mail routing.", "RFC 5321", "No mail delivery is attempted."},
	{"email.spf", "email", "Sender policy framework", "TXT response at the domain", "Review authorized senders and SPF policy.", "RFC 7208", "No messages are sent; dependencies may be incomplete."},
	{"email.dmarc", "email", "Domain message authentication policy", "DMARC TXT responses", "Review the intended DMARC policy and alignment.", "RFC 7489", "Actual message alignment and delivery are not measured."},
	{"email.dkim", "email", "DKIM selector configuration", "TXT responses for explicitly declared selectors", "Review selector publication and key rotation.", "RFC 6376", "Undeclared selectors and message signatures are not assessed."},
	{"tls.certificate", "tls", "TLS certificate", "Guarded TLS handshake and certificate chain", "Review certificate validity, names and trust configuration.", "RFC 5280", "Results reflect the observed endpoint and configured trust store."},
	{"tls.protocols", "tls", "TLS protocol support", "Guarded version-specific TLS handshakes", "Disable obsolete protocols and review modern TLS support.", "RFC 8446", "Only the permitted endpoint and supported probes are observed."},
	{"http.response", "http", "HTTP response security headers", "Guarded HTTPS response headers and cookies", "Review security headers and cookie attributes for the application.", "RFC 9110", "One response cannot establish application-wide behavior."},
}

func protocolRules() []infra.Rule {
	out := make([]infra.Rule, 0, len(protocolChecks))
	for _, p := range protocolChecks {
		w := infra.WorkloadRule{ID: p.id, Version: "1", Title: p.title, Description: "Existing protocol check: " + p.title + ".",
			Provider: p.provider, ResourceType: "domain", Severity: "varies", RequiredEvidence: p.evidence,
			Applicability: "Authorized baseline assessment", Remediation: p.remediation, References: []string{p.reference},
			Limitations: p.limitations, FindingState: findings.Fail}
		out = append(out, infra.Rule{WorkloadRule: w, CheckID: p.id, Severities: []string{"varies by finding"},
			States: []findings.State{findings.Fail, findings.Warning}})
	}
	return out
}
