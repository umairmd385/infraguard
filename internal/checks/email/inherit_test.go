package email

import (
	"context"
	"slices"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

func TestDMARCInheritsFromDeclaredParent(t *testing.T) {
	txt := func(v string) netguard.Answer {
		return netguard.Answer{Outcome: "answer", Records: []netguard.Record{{Type: "TXT", Value: v}}}
	}
	none := netguard.Answer{Outcome: "nxdomain"}
	for name, tc := range map[string]struct {
		target   string
		declared []string
		record   string
		want     findings.State
		queried  int
	}{
		"sp wins":              {"api.example.com", []string{"example.com"}, "v=DMARC1; p=none; sp=reject", findings.Pass, 2},
		"p applies without sp": {"api.example.com", []string{"example.com"}, "v=DMARC1; p=reject", findings.Pass, 2},
		"weak inherited":       {"api.example.com", []string{"example.com"}, "v=DMARC1; p=reject; sp=none", findings.Warning, 2},
		"parent not declared":  {"api.example.com", nil, "v=DMARC1; p=reject", findings.Unknown, 1},
		"gap in the chain":     {"a.b.example.com", []string{"example.com"}, "v=DMARC1; p=reject", findings.Unknown, 1},
		"invalid parent":       {"api.example.com", []string{"example.com"}, "v=DMARC1; p=bogus", findings.Unknown, 2},
	} {
		q := &fakeQuerier{answers: map[string]netguard.Answer{
			"_dmarc." + tc.target + " TXT": none,
			"_dmarc.example.com TXT":       txt(tc.record),
		}}
		check := NewDMARC(q, tc.declared...)
		res, err := check.Run(context.Background(), netguard.Handle{}, tc.target)
		if err != nil || res.State != tc.want || len(res.Observations) != tc.queried {
			t.Errorf("%s: state=%s observations=%d err=%v", name, res.State, len(res.Observations), err)
		}
		if tc.queried == 2 && !slices.Contains(check.Operations(tc.target), "dns:_dmarc.example.com:TXT") {
			t.Errorf("%s: parent operation not declared: %v", name, check.Operations(tc.target))
		}
	}
}
