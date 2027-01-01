package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/cloudposture"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
)

// parseRules reads: rules [explain ID | --provider P] [--format text|json].
func parseRules(c *command, args []string) bool {
	c.format = "text"
	if len(args) >= 2 && args[0] == "explain" {
		c.ruleID, args = args[1], args[2:]
	}
	seen := map[string]bool{}
	for ; len(args) >= 2; args = args[2:] {
		name, value := args[0], args[1]
		if seen[name] {
			return false
		}
		seen[name] = true
		switch {
		case name == "--format" && slices.Contains([]string{"text", "json"}, value):
			c.format = value
		case name == "--provider" && c.ruleID == "" && slices.Contains([]string{"aws", "azure", "gcp", "kubernetes", "host", "dockerfile", "terraform", "secrets", "dependencies", "compose", "cloudformation", "arm", "oci", "kustomize", "dns", "email", "tls", "http"}, value):
			c.ruleProvider = value
		default:
			return false
		}
	}
	return len(args) == 0
}

func runRules(c command, out io.Writer, diag *output.Sink) int {
	catalogue := infra.Rules()
	catalogue = append(catalogue, protocolRules()...)
	for _, r := range cloudposture.Rules() {
		w := infra.WorkloadRule{ID: r.ID, Version: r.Version, Title: r.Fact, Description: "Checks the declared " + r.Fact + " fact.",
			Provider: r.Provider, ResourceType: r.ResourceType, Severity: r.Severity, RequiredEvidence: r.Fact,
			Applicability: "Normalized offline cloud snapshots", Remediation: r.Remediation,
			Limitations: "Declared configuration only. Missing facts are unknown.", FindingState: findings.Fail}
		catalogue = append(catalogue, infra.Rule{WorkloadRule: w, CheckID: "cloud." + r.ResourceType,
			Severities: []string{r.Severity}, States: []findings.State{findings.Fail}})
	}
	for _, r := range offline.Rules() {
		w := infra.WorkloadRule{ID: r.ID, Version: r.Version, Title: r.Title, Description: r.Title + ".",
			Provider: r.Provider, ResourceType: "source", Severity: r.Severity, RequiredEvidence: r.Evidence,
			Applicability: "Selected local files", Remediation: r.Remediation, References: []string{r.Reference},
			Limitations: r.Limitations, FindingState: findings.Fail}
		catalogue = append(catalogue, infra.Rule{WorkloadRule: w, CheckID: "offline." + r.Provider,
			Severities: []string{r.Severity}, States: []findings.State{findings.Fail}})
	}
	rules := slices.DeleteFunc(catalogue, func(r infra.Rule) bool {
		return c.ruleProvider != "" && r.Provider != c.ruleProvider || c.ruleID != "" && r.ID != c.ruleID
	})
	if len(rules) == 0 {
		diag.Line("rules: no such rule; infraguard rules lists them")
		return ExitInvalid
	}
	var err error
	switch {
	case c.format == "json":
		err = json.NewEncoder(out).Encode(struct {
			Version int          `json:"version"`
			Rules   []infra.Rule `json:"rules"`
		}{1, rules})
	case c.ruleID != "":
		r := rules[0]
		_, err = fmt.Fprintf(out, "%s v%s: %s\n%s\n\nCheck: %s (%s %s)\nSeverity: %s\nEvidence: %s\nApplies to: %s\nRemediation: %s\nLimitations: %s\nReferences: %s\n",
			r.ID, r.Version, r.Title, r.Description, r.CheckID, r.Provider, r.ResourceType, strings.Join(r.Severities, ", "),
			r.RequiredEvidence, r.Applicability, r.Remediation, r.Limitations, strings.Join(r.References, " "))
	default:
		for _, r := range rules {
			if _, err = fmt.Fprintf(out, "%-34s %-9s %-10s %s\n", r.ID, r.Severity, r.Provider, r.Title); err != nil {
				break
			}
		}
		if err == nil {
			_, err = fmt.Fprintf(out, "%d rules and check descriptors. Details: infraguard rules explain ID\n", len(rules))
		}
	}
	if err != nil {
		diag.Line("rules: cannot write catalogue")
		return ExitInternal
	}
	return ExitOK
}
