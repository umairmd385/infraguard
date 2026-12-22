package email

import (
	"context"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

func TestDMARCWeakSubdomainPolicy(t *testing.T) {
	for record, want := range map[string]findings.State{
		"v=DMARC1; p=reject; sp=none":     findings.Warning,
		"v=DMARC1; p=quarantine; sp=none": findings.Warning,
		"v=DMARC1; p=reject; sp=reject":   findings.Pass,
		"v=DMARC1; p=reject":              findings.Pass,
	} {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			"_dmarc.example.com TXT": {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: record}}},
		}}
		res, err := NewDMARC(q).Run(context.Background(), netguard.Handle{}, "example.com")
		if err != nil || res.State != want {
			t.Fatalf("%q: state=%s err=%v, want %s", record, res.State, err, want)
		}
	}
}

func TestSPFAllowAllRanges(t *testing.T) {
	for record, want := range map[string]findings.State{
		"v=spf1 ip4:0.0.0.0/0 -all":  findings.Fail,
		"v=spf1 ip6:::/0 -all":       findings.Fail,
		"v=spf1 ip4:0.0.0.0/1 -all":  findings.Fail,
		"v=spf1 -ip4:0.0.0.0/0 -all": findings.Pass,
		"v=spf1 ip4:10.0.0.0/8 -all": findings.Pass,
		"v=spf1 ip4:192.0.2.1 -all":  findings.Pass,
	} {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			"example.com TXT": {Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: record}}},
		}}
		res, err := NewSPF(q).Run(context.Background(), netguard.Handle{}, "example.com")
		if err != nil || res.State != want {
			t.Fatalf("%q: state=%s err=%v, want %s", record, res.State, err, want)
		}
	}
}
