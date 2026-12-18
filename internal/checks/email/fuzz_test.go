package email

import (
	"testing"

	"github.com/umairmd385/infraguard/internal/netguard"
)

func FuzzParseSPF(f *testing.F) {
	for _, seed := range []string{
		"v=spf1 include:_spf.example.com -all",
		"v=spf1 a mx ptr:mail.example ~all",
		"v=spf1 redirect=_spf.example.net",
		"v=spf1 all",
		"v=spf1\x00 -all",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_ = isSPF1(raw)
		p, ok := parseSPF(raw)
		if ok && p.lookups < 0 {
			t.Fatalf("negative lookup count: %d", p.lookups)
		}
	})
}

func FuzzParseDMARC(f *testing.F) {
	for _, seed := range []string{
		"v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com",
		"v=DMARC1; p=none; pct=50; t=y",
		"v=DMARC1; p=bogus",
		"v=DMARC1\x07; p=reject",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_ = isDMARC1(raw)
		_, _ = parseDMARC(raw)
	})
}

func FuzzParseDKIM(f *testing.F) {
	for _, seed := range []string{
		"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
		"v=DKIM1; k=ed25519; p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"v=DKIM1; p=",
		"k=rsa; p=bad!@#",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = parseDKIMTags(raw)
		if _, _, err := inspectDKIMRecord("example.com", "s1", "s1._domainkey.example.com", []netguard.Record{{Type: "TXT", Value: raw}}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
