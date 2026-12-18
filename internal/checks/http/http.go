// Package http implements the M2-D native HTTP response posture check
// (http.response).
package http

import (
	"context"
	"net/netip"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const version = "1"

// Getter is the narrow guard surface needed by http.response.
type Getter interface {
	Resolve(ctx context.Context, h netguard.Handle) (netguard.Resolution, error)
	Get(ctx context.Context, h netguard.Handle, addr netip.Addr) (netguard.Response, error)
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

func finish(obs []findings.Observation, found []findings.Finding, truncated bool) engine.Result {
	if len(found) == 0 {
		if truncated {
			return engine.Result{State: findings.Unknown, Reason: "truncated_evidence", Observations: obs}
		}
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
