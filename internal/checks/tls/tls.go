// Package tls implements the M2-C native TLS posture checks
// (tls.certificate, tls.protocols).
package tls

import (
	"context"
	"errors"
	"net/netip"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const version = "1"

// Dialer is the narrow guard surface needed by TLS checks.
type Dialer interface {
	Resolve(ctx context.Context, h netguard.Handle) (netguard.Resolution, error)
	Handshake(ctx context.Context, h netguard.Handle, addr netip.Addr) (netguard.TLSInfo, error)
	HandshakeAt(ctx context.Context, h netguard.Handle, addr netip.Addr, version uint16) (netguard.Probe, error)
}

func ops(target string) []string {
	return []string{"dns:" + target + ":A", "dns:" + target + ":AAAA", "tcp:443", "tls"}
}

func gapReason(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, netguard.ErrRefused):
		return "refused"
	default:
		return "failed"
	}
}

func resolveTargets(ctx context.Context, d Dialer, h netguard.Handle) (netguard.Resolution, error) {
	if d == nil {
		return netguard.Resolution{}, errors.New("tls dialer unavailable")
	}
	res, err := d.Resolve(ctx, h)
	if err != nil {
		return netguard.Resolution{}, err
	}
	if len(res.Blocked) > 0 {
		return netguard.Resolution{}, netguard.ErrBlocked
	}
	if len(res.Addresses) == 0 {
		return netguard.Resolution{}, netguard.ErrConnect
	}
	return res, nil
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
