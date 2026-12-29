package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/output"
)

func runRules(format string, out io.Writer, diag *output.Sink) int {
	rules := infra.WorkloadRules()
	var err error
	if format == "json" {
		err = json.NewEncoder(out).Encode(struct {
			Version int                  `json:"version"`
			Rules   []infra.WorkloadRule `json:"rules"`
		}{1, rules})
	} else {
		for _, rule := range rules {
			if _, err = fmt.Fprintf(out, "%s v%s [%s] %s\n  Evidence: %s\n  Remediation: %s\n  Limitations: %s\n",
				rule.ID, rule.Version, rule.Severity, rule.Title, rule.RequiredEvidence, rule.Remediation, rule.Limitations); err != nil {
				break
			}
		}
	}
	if err != nil {
		diag.Line("rules: cannot write catalogue")
		return ExitInternal
	}
	return ExitOK
}
