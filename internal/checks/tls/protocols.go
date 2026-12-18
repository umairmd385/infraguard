package tls

import (
	"context"
	"fmt"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const protocolsCheckID = "tls.protocols"

type protoSpec struct {
	code  uint16
	id    string
	label string
}

var probedVersions = []protoSpec{
	{code: 0x0301, id: "1.0", label: "TLS 1.0"},
	{code: 0x0302, id: "1.1", label: "TLS 1.1"},
	{code: 0x0303, id: "1.2", label: "TLS 1.2"},
	{code: 0x0304, id: "1.3", label: "TLS 1.3"},
}

// Protocols probes TLS 1.0 through 1.3 support on the first resolved address.
type Protocols struct{ d Dialer }

// NewProtocols constructs the tls.protocols check.
func NewProtocols(d Dialer) Protocols { return Protocols{d: d} }

func (Protocols) Version() string                   { return version }
func (Protocols) Operations(target string) []string { return ops(target) }

func (c Protocols) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	res, err := resolveTargets(ctx, c.d, h)
	if err != nil {
		return engine.Result{}, err
	}
	addr := res.Addresses[0]
	totalAddrs := len(res.Addresses)

	obs := make([]findings.Observation, 0, len(probedVersions))
	results := make(map[string]netguard.Probe, len(probedVersions))
	okCount := 0
	var lastErr error

	for _, v := range probedVersions {
		obsID := "tls:" + addr.String() + ":" + v.id
		p, err := c.d.HandshakeAt(ctx, h, addr, v.code)
		if err != nil {
			lastErr = err
			obs = append(obs, findings.Observation{ID: obsID, Status: findings.Incomplete, Reason: gapReason(err)})
			continue
		}
		obs = append(obs, findings.Observation{ID: obsID, Status: findings.Observed})
		results[v.id] = p
		okCount++
	}

	if okCount == 0 {
		return engine.Result{}, lastErr
	}

	var found []findings.Finding
	now := time.Now().UTC()
	scopeNote := fmt.Sprintf("Sampled endpoint %s (1 of %d resolved addresses).", addr.String(), totalAddrs)

	tlsEvidence := func(ver string, p netguard.Probe) (findings.Evidence, error) {
		return findings.NewEvidence("tls_result", map[string]string{
			"version": ver,
			"result":  fmt.Sprintf("%s;verification=%s;endpoint=%s;sampled=1_of_%d", p.Negotiation, p.Verification, addr.String(), totalAddrs),
		}, now)
	}

	// Legacy TLS 1.0 and 1.1 remain confirmed findings even when certificate verification fails (IG-M2P-R2-01).
	for _, legacy := range []struct {
		id, label, key string
	}{
		{"1.0", "TLS 1.0", "tls10-accepted"},
		{"1.1", "TLS 1.1", "tls11-accepted"},
	} {
		p, ok := results[legacy.id]
		if ok && p.Negotiation == netguard.Accepted {
			ev, err := tlsEvidence(legacy.label, p)
			if err != nil {
				return engine.Result{}, err
			}
			f, err := makeFinding(protocolsCheckID, target, legacy.key, findings.Fail, "medium", "high",
				legacy.label+" is accepted",
				legacy.label+" is deprecated by RFC 8996 and relies on weak cryptographic constructions.",
				fmt.Sprintf("%s handshake negotiated %s on %s (verification=%s). %s", legacy.label, p.Negotiation, addr.String(), p.Verification, scopeNote),
				"Disable "+legacy.label+" on the TLS listener and require TLS 1.2+.", ev)
			if err != nil {
				return engine.Result{}, err
			}
			found = append(found, f)
		}
	}

	p12, ok12 := results["1.2"]
	p13, ok13 := results["1.3"]
	switch {
	case ok12 && ok13 && p12.Negotiation == netguard.RejectedByServer && p13.Negotiation == netguard.RejectedByServer:
		ev, err := tlsEvidence("TLS 1.2, TLS 1.3", p13)
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(protocolsCheckID, target, "no-modern-tls", findings.Fail, "high", "high",
			"Neither TLS 1.2 nor TLS 1.3 is accepted",
			"Modern clients require TLS 1.2 or TLS 1.3 and reject endpoints limited to deprecated TLS versions.",
			fmt.Sprintf("Both TLS 1.2 and TLS 1.3 handshakes were rejected by server. %s", scopeNote),
			"Enable TLS 1.2 and TLS 1.3 with modern cipher suites.", ev)
		if err != nil {
			return engine.Result{}, err
		}
		found = append(found, f)
	case ok13 && p13.Negotiation == netguard.RejectedByServer:
		ev, err := tlsEvidence("TLS 1.3", p13)
		if err != nil {
			return engine.Result{}, err
		}
		f, err := makeFinding(protocolsCheckID, target, "tls13-not-supported", findings.Warning, "low", "high",
			"TLS 1.3 is not supported",
			"Without TLS 1.3, connections incur extra handshake latency and lack TLS 1.3 forward-secrecy improvements.",
			fmt.Sprintf("TLS 1.3 handshake returned rejected_by_server while TLS 1.2 was not rejected. %s", scopeNote),
			"Enable TLS 1.3 on the TLS terminator.", ev)
		if err != nil {
			return engine.Result{}, err
		}
		found = append(found, f)
	}

	if len(found) == 0 {
		for _, v := range probedVersions {
			p, ok := results[v.id]
			if !ok || p.Negotiation == netguard.Inconclusive || p.Negotiation == netguard.ClientCannotTest {
				return engine.Result{State: findings.Unknown, Reason: "inconclusive_tls_negotiation", Observations: obs}, nil
			}
		}
	}

	return finish(obs, found), nil
}
