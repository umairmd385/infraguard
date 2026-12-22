package repo

import (
	"errors"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

func FuzzParseGitleaks(f *testing.F) {
	for _, seed := range []string{
		`[{"RuleID":"r","File":"a.env","StartLine":3}]`, `[]`, `null`, ``, `[{}]`, `[`, `[]{}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		out := Parse("/repo", raw, time.Unix(1, 0))
		if out.Check.State == findings.Pass && len(out.Findings) > 0 {
			t.Fatalf("passed with %d findings", len(out.Findings))
		}
		var c findings.Collector
		for _, finding := range out.Findings {
			if err := c.Add(finding); err != nil && !errors.Is(err, findings.ErrDuplicate) && !errors.Is(err, findings.ErrOmitted) {
				t.Fatalf("invalid finding: %v", err)
			}
		}
	})
}
