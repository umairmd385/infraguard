package tls

import (
	"crypto/x509"
	"testing"
	"time"
)

func FuzzInspectCertificate(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return
		}
		_ = weakChainSignature([]*x509.Certificate{cert})
		_ = weakChainKey([]*x509.Certificate{cert})
		_ = cabForumMaxDays(cert.NotBefore)
		_, _ = certEvidence(cert, "deadbeef", time.Unix(0, 0).UTC())
	})
}
