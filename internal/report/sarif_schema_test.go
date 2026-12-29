package report

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

// TestExportSARIFSchemaFixtures exports actual renderer output for offline schema validation.
func TestExportSARIFSchemaFixtures(t *testing.T) {
	dir := os.Getenv("INFRAGUARD_SARIF_FIXTURES_DIR")
	if dir == "" {
		t.Skip("set INFRAGUARD_SARIF_FIXTURES_DIR to export schema fixtures")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*findings.Report){
		"empty": func(*findings.Report) {},
		"results": func(r *findings.Report) {
			for i, severity := range []string{"critical", "high", "medium", "low", "info"} {
				f := makeFinding(t, "http.response", fmt.Sprintf("cookie:%d", i), severity,
					"Untrusted <script>alert('x')</script> & \"quoted\"", "Impact.", "Fix.", nil, nil, nil)
				if i == 3 {
					f.Acceptance = &findings.Acceptance{ExceptionID: "ex-1", ApprovedBy: "Reviewer", Reference: "CHG-9", NotAfter: "2027-01-31T00:00:00Z"}
					r.Digests["exceptions"] = strings.Repeat("2", 64)
				}
				r.Findings = append(r.Findings, f)
			}
		},
		"incomplete": func(r *findings.Report) {
			r.Execution, r.Outcome = "aborted", "undetermined"
			r.Checks[0].State, r.Checks[0].Reason = findings.Unknown, "cancelled"
			r.Checks[0].Completeness = findings.Partial
		},
		"large": func(r *findings.Report) {
			for i := 0; i < 2000; i++ {
				r.Findings = append(r.Findings, makeFinding(t, "repo.secrets", fmt.Sprintf("key:file-%d", i), "high", "Finding", "Impact.", "Fix.", nil, nil, nil))
			}
		},
	}
	for name, prepare := range cases {
		r := baseReport(t)
		prepare(&r)
		var b bytes.Buffer
		if err := writeSARIF(&b, r); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".sarif"), b.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
