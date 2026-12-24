// Package email implements the M2-B native email posture checks
// (email.mx, email.spf, email.dmarc, email.dkim).
package email

import (
	"context"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const version = "1"

// Querier is the narrow guard surface needed by email checks.
type Querier interface {
	Query(ctx context.Context, h netguard.Handle, name, typ string) (netguard.Answer, error)
}

func observed(members ...string) []findings.Observation {
	out := make([]findings.Observation, len(members))
	for i, m := range members {
		out[i] = findings.Observation{ID: m, Status: findings.Observed}
	}
	return out
}

func dnsEvidence(name, rrType, value string) (findings.Evidence, error) {
	return findings.NewEvidence("dns_record", map[string]string{
		"name":  name,
		"type":  rrType,
		"value": value,
	}, time.Now().UTC())
}

func makeFinding(checkID, target, key string, state findings.State, severity, confidence, title, impact, verification, remediation string, ev ...findings.Evidence) (findings.Finding, error) {
	return findings.New(findings.Input{
		CheckID:      checkID,
		CheckVersion: version,
		Asset:        findings.Asset{Kind: "domain", Name: target},
		Key:          key,
		State:        state,
		Severity:     severity,
		Confidence:   confidence,
		Title:        title,
		Impact:       impact,
		Verification: verification,
		Evidence:     ev,
		Remediation:  findings.Remediation{General: remediation},
	})
}

func finish(obs []findings.Observation, found []findings.Finding) engine.Result {
	if len(found) == 0 {
		return engine.Result{State: findings.Pass, Observations: obs}
	}
	state := findings.Warning
	for _, f := range found {
		if f.State == findings.Fail {
			state = findings.Fail
			break
		}
	}
	return engine.Result{State: state, Findings: found, Observations: obs}
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func splitTagValues(raw string) ([]string, bool) {
	// RFC 9989 allows spaces and tabs around separators, and nothing else.
	raw = strings.ReplaceAll(raw, "\t", " ")
	if hasControlChar(raw) {
		return nil, false
	}
	parts := strings.Split(raw, ";")
	var out []string
	for _, p := range parts {
		p = strings.Trim(p, " ")
		if p != "" {
			out = append(out, p)
		}
	}
	return out, len(out) > 0
}
