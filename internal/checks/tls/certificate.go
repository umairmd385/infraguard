package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const (
	certCheckID    = "tls.certificate"
	maxCertAddrs   = 4
	expiringWindow = 30 * 24 * time.Hour
)

// CA/B Forum TLS certificate maximum lifetime schedule boundaries (IG-M2P-R2-02).
var (
	cabDate200 = time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	cabDate100 = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	cabDate47  = time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC)
)

// Certificate inspects leaf certificates and chains over up to four pinned addresses.
type Certificate struct {
	d   Dialer
	now func() time.Time
}

// NewCertificate constructs the tls.certificate check.
func NewCertificate(d Dialer) Certificate { return Certificate{d: d, now: time.Now} }

func (Certificate) Version() string                   { return version }
func (Certificate) Operations(target string) []string { return ops(target) }

func (c Certificate) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	res, err := resolveTargets(ctx, c.d, h)
	if err != nil {
		return engine.Result{}, err
	}
	nowFn := c.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	addrs := res.Addresses[:min(len(res.Addresses), maxCertAddrs)]
	obs := make([]findings.Observation, 0, len(addrs))
	var found []findings.Finding
	seenFinding := map[string]bool{}
	seenFP := map[string]bool{}
	firstFP, firstAddr := "", ""
	okCount := 0
	var lastErr error

	addFinding := func(key string, state findings.State, sev, conf, title, impact, verify, rem string, ev findings.Evidence) error {
		// Key uniquely determines Finding.Fingerprint; emit each key at most once per check.
		if seenFinding[key] {
			return nil
		}
		seenFinding[key] = true
		f, err := makeFinding(certCheckID, target, key, state, sev, conf, title, impact, verify, rem, ev)
		if err != nil {
			return err
		}
		found = append(found, f)
		return nil
	}

	for _, addr := range addrs {
		id := "tls:" + addr.String()
		info, err := c.d.Handshake(ctx, h, addr)
		if err != nil {
			lastErr = err
			obs = append(obs, findings.Observation{ID: id, Status: findings.Incomplete, Reason: gapReason(err)})
			continue
		}
		if len(info.Chain) == 0 {
			lastErr = netguard.ErrTLS
			obs = append(obs, findings.Observation{ID: id, Status: findings.Incomplete, Reason: "failed"})
			continue
		}
		obs = append(obs, findings.Observation{ID: id, Status: findings.Observed})
		okCount++

		leaf := info.Chain[0]
		sum := sha256.Sum256(leaf.Raw)
		fp := hex.EncodeToString(sum[:])
		if firstFP == "" {
			firstFP, firstAddr = fp, addr.String()
		}
		seenFP[fp] = true

		ev, err := certEvidence(leaf, fp, now)
		if err != nil {
			return engine.Result{}, err
		}
		scopeNote := fmt.Sprintf("Endpoint %s (%d of %d resolved addresses sampled); certificate lifetime control not evaluated because public-root provenance and verified issuance time cannot be established from TLSInfo alone.",
			addr.String(), len(addrs), len(res.Addresses))

		// Each problem is its own finding, so excepting one never hides another.
		expired, early := now.After(leaf.NotAfter), now.Before(leaf.NotBefore)
		misnamed := leaf.VerifyHostname(target) != nil
		if expired {
			if err := addFinding("cert-expired", findings.Fail, "high", "high",
				"TLS leaf certificate has expired",
				"Clients reject expired certificates, breaking HTTPS connectivity and trust.",
				fmt.Sprintf("Leaf NotAfter %s is in the past at %s. %s", leaf.NotAfter.UTC().Format(time.RFC3339), now.Format(time.RFC3339), scopeNote),
				"Renew and deploy a valid certificate covering "+target+".", ev); err != nil {
				return engine.Result{}, err
			}
		}
		if early {
			if err := addFinding("cert-not-yet-valid", findings.Fail, "high", "high",
				"TLS leaf certificate is not yet valid",
				"Clients reject certificates whose NotBefore timestamp is in the future.",
				fmt.Sprintf("Leaf NotBefore %s is after %s. %s", leaf.NotBefore.UTC().Format(time.RFC3339), now.Format(time.RFC3339), scopeNote),
				"Deploy a certificate already within its validity window or check issuer/server clock sync.", ev); err != nil {
				return engine.Result{}, err
			}
		}
		if misnamed {
			if err := addFinding("cert-name-mismatch", findings.Fail, "high", "high",
				"TLS leaf certificate does not match target hostname",
				"Clients fail TLS hostname verification when the certificate SAN/CN excludes the requested domain.",
				fmt.Sprintf("Hostname verification failed for %s. %s", target, scopeNote),
				"Issue and deploy a certificate containing "+target+" in SubjectAlternativeName.", ev); err != nil {
				return engine.Result{}, err
			}
		}
		// A failure fully explained by the findings above is not reported twice.
		if !info.Verified && !(info.ChainTrusted && (expired || early || misnamed)) {
			problem := info.Problem
			if problem == "" {
				problem = "chain or trust verification failed"
			}
			if err := addFinding("cert-verification-failed", findings.Fail, "high", "high",
				"TLS certificate chain failed trust verification",
				"Clients that rely on system trust roots cannot verify this server's identity.",
				fmt.Sprintf("Trust verification reported %q. %s", problem, scopeNote),
				"Serve a complete intermediate chain signed by a trusted certificate authority.", ev); err != nil {
				return engine.Result{}, err
			}
		}

		if !now.After(leaf.NotAfter) && !now.Before(leaf.NotBefore) && leaf.NotAfter.Sub(now) <= expiringWindow {
			if err := addFinding("cert-expiring-soon", findings.Warning, "medium", "high",
				"TLS leaf certificate expires within 30 days",
				"An imminent expiration risks an outage if automated renewal fails.",
				fmt.Sprintf("Leaf expires at %s (within 30 days of %s). %s", leaf.NotAfter.UTC().Format(time.RFC3339), now.Format(time.RFC3339), scopeNote),
				"Ensure automated certificate renewal and rotation are healthy before expiration.", ev); err != nil {
				return engine.Result{}, err
			}
		}

		if sig := weakChainSignature(info.Chain); sig != "" {
			if err := addFinding("cert-weak-signature", findings.Fail, "high", "high",
				"TLS certificate chain uses a weak signature algorithm",
				"MD5 and SHA-1 signatures are cryptographically broken and rejected by modern TLS clients.",
				fmt.Sprintf("Observed signature algorithm %s on a non-root certificate in the presented chain. %s", sig, scopeNote),
				"Reissue certificates in the chain using SHA-256 or stronger signature algorithms.", ev); err != nil {
				return engine.Result{}, err
			}
		}

		if keyDesc := weakChainKey(info.Chain); keyDesc != "" {
			if err := addFinding("cert-weak-key", findings.Fail, "high", "high",
				"TLS certificate uses an undersized public key",
				"RSA keys below 2048 bits and ECDSA keys below 256 bits provide insufficient cryptographic strength.",
				fmt.Sprintf("Observed %s in the presented chain. %s", keyDesc, scopeNote),
				"Replace certificates using RSA >= 2048 bits or ECDSA P-256+ / Ed25519 keys.", ev); err != nil {
				return engine.Result{}, err
			}
		}

		if len(seenFP) > 1 {
			if err := addFinding("cert-differs-by-address", findings.Warning, "info", "high",
				"Different leaf certificates observed across target addresses",
				"Inconsistent certificate deployments across endpoints can indicate stale nodes or partial rotations.",
				fmt.Sprintf("Endpoint %s presented leaf SHA-256 %s, differing from endpoint %s. %s", addr.String(), fp, firstAddr, scopeNote),
				"Verify that all endpoints serving "+target+" present the expected current certificate.", ev); err != nil {
				return engine.Result{}, err
			}
		}
	}

	if okCount == 0 {
		return engine.Result{}, lastErr
	}
	if okCount < len(addrs) && len(found) == 0 {
		return engine.Result{State: findings.Unknown, Reason: "incomplete_observations", Observations: obs}, nil
	}
	return finish(obs, found), nil
}

func certEvidence(leaf *x509.Certificate, fp string, at time.Time) (findings.Evidence, error) {
	names := append([]string(nil), leaf.DNSNames...)
	return findings.NewEvidence("certificate", map[string]string{
		"subject":    leaf.Subject.String(),
		"issuer":     leaf.Issuer.String(),
		"not_before": leaf.NotBefore.UTC().Format(time.RFC3339),
		"not_after":  leaf.NotAfter.UTC().Format(time.RFC3339),
		"dns_names":  strings.Join(names, ","),
		"serial":     leaf.SerialNumber.Text(16),
		"sha256":     fp,
	}, at)
}

func weakChainSignature(chain []*x509.Certificate) string {
	for i, c := range chain {
		// Legacy SHA-1 self-issued root trust anchors do not rely on their self-signature for security.
		if i > 0 && bytes.Equal(c.RawIssuer, c.RawSubject) {
			continue
		}
		switch c.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			return c.SignatureAlgorithm.String()
		}
	}
	return ""
}

func weakChainKey(chain []*x509.Certificate) string {
	for _, c := range chain {
		switch pub := c.PublicKey.(type) {
		case *rsa.PublicKey:
			if bits := pub.N.BitLen(); bits < 2048 {
				return fmt.Sprintf("RSA %d-bit key", bits)
			}
		case *ecdsa.PublicKey:
			if bits := pub.Curve.Params().BitSize; bits < 256 {
				return fmt.Sprintf("ECDSA %d-bit key", bits)
			}
		}
	}
	return ""
}

// cabForumMaxDays returns the CA/B Forum maximum TLS certificate validity days
// for a verified issuance timestamp per IG-M2P-R2-02.
func cabForumMaxDays(issuedAt time.Time) int {
	t := issuedAt.UTC()
	switch {
	case !t.Before(cabDate47):
		return 47
	case !t.Before(cabDate100):
		return 100
	case !t.Before(cabDate200):
		return 200
	default:
		return 398
	}
}
