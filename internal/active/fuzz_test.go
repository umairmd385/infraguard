package active

import (
	"errors"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// Scanner output is hostile input: it must never panic, never yield a finding
// the collector would reject, and never pass while reporting findings.
func FuzzParseScannerOutput(f *testing.F) {
	for _, seed := range []string{
		`<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>`,
		`{"template-id":"x","info":{"severity":"high","name":"n"}}`,
		`{"site":[{"alerts":[{"pluginid":"1","alert":"a","riskdesc":"High (Medium)"}]}]}`,
		``, `{`, `<!DOCTYPE x>`, `null`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		for check, tool := range map[string]string{
			"active.port-scan": "nmap", "active.service-detection": "nmap",
			"active.vuln-check": "nuclei", "active.web-passive": "zap",
		} {
			out := ParseOutput(check, tool, "example.com", "domain", raw, time.Unix(1, 0))
			if out.Check.State == findings.Pass && len(out.Findings) > 0 {
				t.Fatalf("%s passed with %d findings", check, len(out.Findings))
			}
			var c findings.Collector
			for _, finding := range out.Findings {
				if err := c.Add(finding); err != nil && !errors.Is(err, findings.ErrDuplicate) && !errors.Is(err, findings.ErrOmitted) {
					t.Fatalf("%s built an invalid finding: %v", check, err)
				}
			}
		}
	})
}
