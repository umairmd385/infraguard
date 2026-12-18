package netguard

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/umairmd385/infraguard/internal/safefile"
)

// The trust snapshot of a run (M2-0 P5): the selected bundle is read once, and
// the digest and the certificate pool are both made from those bytes. Nothing
// reads the file again, and the system pool of the Go runtime is never used.
//
// A snapshot identifies what was trusted, not who vouches for it: a locally
// added root is in the operating system's bundle too, so membership never shows
// that a root is publicly trusted.

// ErrTrust is returned when no usable trust snapshot can be made.
var ErrTrust = errors.New("trust store cannot be loaded")

const (
	maxTrustBytes = 4 << 20
	maxTrustCerts = 1000
)

type trustSource struct{ id, path string }

// trustSources are the supported bundles, in order of precedence. Each path is
// the regular file itself, not one of the links to it. Only this package's
// tests replace the list; every id satisfies findings.ValidTrustSource.
var trustSources = []trustSource{
	{"debian-ca-certificates", "/etc/ssl/certs/ca-certificates.crt"}, // Debian, Ubuntu, Alpine
	{"rhel-ca-trust", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"},
	{"suse-ca-bundle", "/var/lib/ca-certificates/ca-bundle.pem"},
}

type trustSnapshot struct {
	source, sha256 string
	pool           *x509.CertPool
}

// loadTrust takes the snapshot of the first source that exists. That source is
// the selected one: if it cannot be used, no other is tried.
func loadTrust(sources []trustSource) (trustSnapshot, error) {
	for _, s := range sources {
		// The rules of ADR-0012: no links, owned by root or this user, not
		// writable by others, in directories of the same kind, bounded.
		data, err := safefile.Read(s.path, maxTrustBytes)
		if errors.Is(err, safefile.ErrNotFound) {
			continue
		}
		var pool *x509.CertPool
		if err == nil {
			pool, err = parseBundle(data)
		}
		if err != nil {
			return trustSnapshot{}, fmt.Errorf("%w (%s): %w", ErrTrust, s.id, err)
		}
		sum := sha256.Sum256(data)
		return trustSnapshot{source: s.id, sha256: hex.EncodeToString(sum[:]), pool: pool}, nil
	}
	return trustSnapshot{}, fmt.Errorf("%w: no supported bundle exists on this system", ErrTrust)
}

var errBundle = errors.New("the bundle is malformed, empty or too large")

// parseBundle accepts only certificate blocks, blank lines and lines starting
// with '#'. Anything else, or any certificate that does not parse, refuses the
// whole bundle: a partly read bundle would not be what the digest names.
func parseBundle(data []byte) (*x509.CertPool, error) {
	const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	pool, count := x509.NewCertPool(), 0
	var block []byte // nil outside a block
	for line := range bytes.Lines(data) {
		text := string(bytes.TrimRight(line, " \t\r\n"))
		if block == nil {
			switch {
			case text == "" || text[0] == '#':
			case text == begin:
				block = append(block, text+"\n"...)
			default:
				return nil, errBundle
			}
			continue
		}
		block = append(block, text+"\n"...)
		if text != end {
			// Base64 has no '-': this is another delimiter inside the block,
			// which the decoder would skip to (IG-M2-P5-M01).
			if strings.Contains(text, "-----") {
				return nil, errBundle
			}
			continue
		}
		p, rest := pem.Decode(block)
		if p == nil || p.Type != "CERTIFICATE" || len(p.Headers) > 0 || len(rest) > 0 || count == maxTrustCerts {
			return nil, errBundle
		}
		cert, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			return nil, errBundle
		}
		pool.AddCert(cert)
		count, block = count+1, nil
	}
	if block != nil || count == 0 {
		return nil, errBundle
	}
	return pool, nil
}
