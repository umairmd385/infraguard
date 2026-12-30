package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
)

func TestRulesDiscovery(t *testing.T) {
	c, ok := parse([]string{"rules", "--format", "json"})
	if !ok || c.format != "json" {
		t.Fatal("invalid rules command")
	}
	var out, diag bytes.Buffer
	if code := runRules(c, &out, output.New(&diag)); code != ExitOK {
		t.Fatalf("%d %s", code, diag.String())
	}
	var doc struct {
		Version int                            `json:"version"`
		Rules   []struct{ ID, Version string } `json:"rules"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Version != 1 || len(doc.Rules) != len(infra.Rules())+len(offline.Rules()) {
		t.Fatalf("catalogue: %s %v", out.String(), err)
	}
	if _, ok := parse([]string{"rules", "--format", "yaml"}); ok {
		t.Fatal("invalid format accepted")
	}
}

func TestRulesFilterAndExplain(t *testing.T) {
	run := func(args ...string) (string, int) {
		c, ok := parse(args)
		if !ok {
			return "", ExitInvalid
		}
		var out, diag bytes.Buffer
		code := runRules(c, &out, output.New(&diag))
		return out.String(), code
	}
	host, code := run("rules", "--provider", "host")
	if code != ExitOK || !strings.Contains(host, "host-ssh-root-login") || strings.Contains(host, "k8s-privileged-pod") || strings.Contains(host, "root-mfa-disabled") {
		t.Errorf("host filter: %d %s", code, host)
	}
	one, code := run("rules", "explain", "vpc-open-ai-port")
	for _, part := range []string{"vpc-open-ai-port", "aws.vpc", "high, low", "Evidence:", "Applies to:", "Remediation:", "Limitations:", "https://"} {
		if code != ExitOK || !strings.Contains(one, part) {
			t.Errorf("explain lacks %q: %s", part, one)
		}
	}
	asJSON, code := run("rules", "explain", "k8s-escalation-path", "--format", "json")
	var doc struct {
		Rules []struct {
			ID      string `json:"id"`
			CheckID string `json:"check_id"`
		} `json:"rules"`
	}
	if code != ExitOK || json.Unmarshal([]byte(asJSON), &doc) != nil || len(doc.Rules) != 1 || doc.Rules[0].CheckID != "k8s.escalation" {
		t.Errorf("json: %d %s", code, asJSON)
	}
	for _, bad := range [][]string{{"rules", "explain", "no-such-rule"}, {"rules", "--provider", "gcp"}, {"rules", "explain"},
		{"rules", "--provider"}, {"rules", "explain", "x", "--provider", "aws"}} {
		if out, code := run(bad...); code == ExitOK || out != "" {
			t.Errorf("%v accepted: %d %s", bad, code, out)
		}
	}
}
