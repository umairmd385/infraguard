package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Negotiation says whether the requested TLS version was negotiated.
type Negotiation string

// Verification says what the certificate check found. It is independent of
// Negotiation (IG-M2P-R2-01).
type Verification string

// The classes. Only these reach a Probe or the ledger.
const (
	Accepted         Negotiation = "accepted"
	RejectedByServer Negotiation = "rejected_by_server"
	Inconclusive     Negotiation = "inconclusive"
	ClientCannotTest Negotiation = "client_cannot_test"

	Verified          Verification = "verified"
	Untrusted         Verification = "untrusted"
	Expired           Verification = "expired"
	HostnameMismatch  Verification = "hostname_mismatch"
	VerificationError Verification = "other_error"
	NotEvaluated      Verification = "not_evaluated"
)

// ErrVersion is returned for a version outside TLS 1.0 to 1.3.
var ErrVersion = errors.New("unsupported TLS version")

// Probe is what one version-pinned handshake showed.
type Probe struct {
	Version      uint16
	Negotiation  Negotiation
	Verification Verification
	CipherSuite  string // empty unless accepted
}

// HandshakeAt makes one handshake pinned to version on a connection of its own
// and closes it. Nothing but the handshake is ever sent: not even close_notify.
//
// What the peer did, certificate included, is a result and not an error. An
// error means the guard could not complete the observation (refusal, limit,
// connection, deadline, ledger); the Probe is then inconclusive.
func (g *Guard) HandshakeAt(ctx context.Context, h Handle, addr netip.Addr, version uint16) (Probe, error) {
	unknown := Probe{Version: version, Negotiation: Inconclusive, Verification: NotEvaluated}
	if version < tls.VersionTLS10 || version > tls.VersionTLS13 {
		return unknown, ErrVersion
	}
	if err := g.reachable(ctx, h, addr, "tcp:443", "tls"); err != nil {
		return unknown, err
	}
	got, err := perform(ctx, g, h, "tls", func(ctx context.Context) (Probe, error) {
		return g.probe(ctx, h.h, addr, unknown)
	})
	if err != nil {
		return unknown, err
	}
	h.complete("tls:"+addr.String()+":"+strings.TrimPrefix(tls.VersionName(version), "TLS "), string(got.Negotiation))
	return got, nil
}

// probe is the TCP action and the TLS action of HandshakeAt.
func (g *Guard) probe(ctx context.Context, h *handle, addr netip.Addr, result Probe) (Probe, error) {
	raw, done, tcp, err := g.socket(ctx, h, addr)
	if err != nil {
		return result, err
	}
	defer done()
	bounded := &boundedConn{Conn: raw, left: maxHandshake}
	conn := tls.Client(bounded, &tls.Config{
		ServerName: h.asset, MinVersion: result.Version, MaxVersion: result.Version,
		// Verification is a separate result below. Nothing is written afterwards.
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
	})
	name := strings.TrimPrefix(tls.VersionName(result.Version), "TLS ")
	handshake, err := g.begin(h, "tls", map[string]string{"connection": tcp, "version": name})
	if err != nil {
		return result, err
	}
	end := func(outcome string) error {
		return handshake.end(outcome, "negotiation", string(result.Negotiation), "verification", string(result.Verification))
	}
	if err := g.mayAct(ctx, h); err != nil {
		return result, errors.Join(err, end("not-sent"))
	}
	var outcome string
	if herr := conn.HandshakeContext(ctx); herr != nil {
		if outcome = interrupted(ctx, herr, "failed"); outcome == "failed" {
			if result.Negotiation = negotiationOf(herr, bounded.wrote); result.Negotiation == ClientCannotTest {
				outcome = "not-sent"
			}
		}
	} else {
		state := conn.ConnectionState()
		result.Negotiation, result.CipherSuite = Accepted, tls.CipherSuiteName(state.CipherSuite)
		result.Verification, outcome = g.verification(h.asset, state.PeerCertificates), "unverified"
		if result.Verification == Verified {
			outcome = "verified"
		}
	}
	return result, end(outcome)
}

// negotiationOf classifies a failed handshake. Only the server's own statement
// about the version is a rejection: its protocol_version alert, or a ServerHello
// choosing a version that was not offered. wrote is false when this client
// failed before offering anything.
func negotiationOf(err error, wrote bool) Negotiation {
	if !wrote {
		return ClientCannotTest
	}
	var op *net.OpError
	const protocolVersion = tls.AlertError(70)
	if errors.As(err, &op) && op.Op == "remote error" && op.Err.Error() == protocolVersion.Error() ||
		strings.HasPrefix(err.Error(), "tls: server selected unsupported protocol version ") {
		return RejectedByServer
	}
	return Inconclusive
}

// verification classifies the chain for the asset. With several faults, the
// first the verifier reports is the one named. A chain over the limit is not
// examined.
func (g *Guard) verification(asset string, chain []*x509.Certificate) Verification {
	if len(chain) == 0 || len(chain) > maxChain {
		return VerificationError
	}
	opts := x509.VerifyOptions{DNSName: asset, Roots: g.roots, Intermediates: x509.NewCertPool()}
	for _, c := range chain[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(opts)
	var invalid x509.CertificateInvalidError
	var name x509.HostnameError
	var authority x509.UnknownAuthorityError
	switch {
	case err == nil:
		return Verified
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired && time.Now().After(invalid.Cert.NotAfter):
		return Expired
	case errors.As(err, &name):
		return HostnameMismatch
	case errors.As(err, &authority):
		return Untrusted
	}
	return VerificationError
}
