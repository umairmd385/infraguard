// Package dns implements the M2-A native DNS assessment checks.
// It uses only the guarded network interface and holds no raw socket or
// filesystem capabilities (ADR-0002, docs/design/CHECK-BOUNDARY.md).
package dns

import (
	"context"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const version = "1"

// Querier is the narrow guard surface needed by DNS checks. Checks never name
// netguard.Guard directly.
type Querier interface {
	Query(ctx context.Context, h netguard.Handle, name, typ string) (netguard.Answer, error)
	Resolve(ctx context.Context, h netguard.Handle) (netguard.Resolution, error)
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

func makeFinding(checkID, target, key, severity, confidence, title, impact, verification, remediation string, ev ...findings.Evidence) (findings.Finding, error) {
	return findings.New(findings.Input{
		CheckID:      checkID,
		CheckVersion: version,
		Asset:        findings.Asset{Kind: "domain", Name: target},
		Key:          key,
		State:        findings.Warning,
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
	return engine.Result{State: findings.Warning, Findings: found, Observations: obs}
}
