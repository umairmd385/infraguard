package email

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"slices"
	"testing"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

func txtAnswer(name, value string) *fakeQuerier {
	return &fakeQuerier{answers: map[string]netguard.Answer{
		name + " TXT": {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: value}}},
	}}
}

func keysOf(res engine.Result) (out []string) {
	for _, f := range res.Findings {
		out = append(out, f.Key)
	}
	return out
}

func TestSPFAddressMechanismRanges(t *testing.T) {
	for record, want := range map[string]findings.State{
		"v=spf1 a/0 -all":                     findings.Fail,
		"v=spf1 mx/0 -all":                    findings.Fail,
		"v=spf1 a:example.com/0 -all":         findings.Fail,
		"v=spf1 mx:example.com/7 -all":        findings.Fail,
		"v=spf1 a//0 -all":                    findings.Fail,
		"v=spf1 a:example.com/24//15 -all":    findings.Fail,
		"v=spf1 a/24 mx/24//64 -all":          findings.Pass,
		"v=spf1 a:example.com//64 -all":       findings.Pass,
		"v=spf1 -a/0 -all":                    findings.Pass,
		"v=spf1 -all a/0":                     findings.Pass,
		"v=spf1 a/33 -all":                    findings.Unknown,
		"v=spf1 a/abc -all":                   findings.Unknown,
		"v=spf1 a:/24 -all":                   findings.Unknown,
		"v=spf1\t+all":                        findings.Fail,
		"v=spf1\t-all":                        findings.Unknown,
		"v=spf1\u00a0-all":                    findings.Warning,
		"v=spf1 ip4:192.0.2.1\u00a0-all -all": findings.Unknown,
	} {
		res, err := NewSPF(txtAnswer("example.com", record)).Run(context.Background(), netguard.Handle{}, "example.com")
		if err != nil || res.State != want {
			t.Errorf("%q: %s %v %v, want %s", record, res.State, keysOf(res), err, want)
		}
	}
}

func TestDMARCWhitespace(t *testing.T) {
	for record, want := range map[string]findings.State{
		"v=DMARC1;\tp=reject":       findings.Pass,
		"v\t=\tDMARC1\t;\tp=reject": findings.Pass,
		"v=DMARC1; p=reject\u00a0":  findings.Fail,
		"v=DMARC1; p=rej\nect":      findings.Fail,
	} {
		res, err := NewDMARC(txtAnswer("_dmarc.example.com", record)).Run(context.Background(), netguard.Handle{}, "example.com")
		if err != nil || res.State != want {
			t.Errorf("%q: %s %v %v, want %s", record, res.State, keysOf(res), err, want)
		}
	}
}

func TestDKIMKeyRestrictions(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw := base64.StdEncoding.EncodeToString(pub)
	base := "v=DKIM1; k=ed25519; p=" + raw
	const qname = "s._domainkey.example.com"
	for record, want := range map[string][]string{
		base:                              nil,
		base + "; h=sha1:sha256; s=email": nil,
		base + "; s=*":                    nil,
		"v=DKIM1;\tk=ed25519;\r\n\th=sha1 :\tsha256; p=" + raw: nil,
		base + "; h=sha1":          {"dkim-hash-unusable:s"},
		base + "; s=tlsrpt":        {"dkim-service-mismatch:s"},
		base + "; h=sha1; s=other": {"dkim-hash-unusable:s", "dkim-service-mismatch:s"},
		base + "; h=":              {"dkim-hash-unusable:s"},
		"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(spki): {"dkim-invalid-key:s"},
		base + "; n=a\nb": {"dkim-invalid-key:s"},
	} {
		res, err := NewDKIM(txtAnswer(qname, record), map[string][]string{"example.com": {"s"}}).
			Run(context.Background(), netguard.Handle{}, "example.com")
		if err != nil || !slices.Equal(keysOf(res), want) {
			t.Errorf("%q: %v %v, want %v", record, keysOf(res), err, want)
		}
	}
}
