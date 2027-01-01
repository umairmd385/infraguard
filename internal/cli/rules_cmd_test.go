package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/cloudposture"
	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
)

type discoveryRule struct {
	ID       string `json:"id"`
	Version  string `json:"version"`
	Provider string `json:"provider"`
}

func discoverRules(t *testing.T, args ...string) []discoveryRule {
	t.Helper()
	c, ok := parse(args)
	if !ok {
		t.Fatalf("invalid command %v", args)
	}
	var out, diag bytes.Buffer
	if code := runRules(c, &out, output.New(&diag)); code != ExitOK {
		t.Fatalf("rules: %d %s", code, diag.String())
	}
	var doc struct {
		Version int             `json:"version"`
		Rules   []discoveryRule `json:"rules"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Version != 1 {
		t.Fatalf("invalid discovery response: version %d, error %v", doc.Version, err)
	}
	return doc.Rules
}

func checkDiscoveryRules(t *testing.T, got []discoveryRule, want map[string]discoveryRule) {
	t.Helper()
	seen := make(map[string]bool, len(got))
	for _, rule := range got {
		if rule.ID == "" || rule.Version == "" || rule.Provider == "" {
			t.Errorf("incomplete discovery entry: %+v", rule)
		}
		if seen[rule.ID] {
			t.Errorf("duplicate discovery ID %q", rule.ID)
		}
		seen[rule.ID] = true
		if expected, ok := want[rule.ID]; !ok || expected != rule {
			t.Errorf("unexpected discovery entry %+v, expected %+v (present %v)", rule, expected, ok)
		}
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("missing discovery ID %q", id)
		}
	}
}

func TestRulesDiscovery(t *testing.T) {
	want := make(map[string]discoveryRule)
	add := func(source, id, version, provider string) {
		t.Helper()
		if id == "" || version == "" || provider == "" {
			t.Fatalf("incomplete %s entry", source)
		}
		if old, exists := want[id]; exists {
			t.Fatalf("duplicate source ID %q in %s: %+v", id, source, old)
		}
		want[id] = discoveryRule{id, version, provider}
	}
	infraRules, protocol, cloud, local := infra.Rules(), protocolRules(), cloudposture.Rules(), offline.Rules()
	for _, count := range []struct {
		name      string
		got, want int
	}{
		{"infrastructure", len(infraRules), 61}, {"cloud posture", len(cloud), 44},
		{"offline", len(local), 31}, {"protocol", len(protocol), 11},
	} {
		if count.got != count.want {
			t.Errorf("%s count = %d, want %d", count.name, count.got, count.want)
		}
	}
	for _, r := range infraRules {
		add("infrastructure", r.ID, r.Version, r.Provider)
	}
	for _, r := range protocol {
		add("protocol", r.ID, r.Version, r.Provider)
	}
	for _, r := range cloud {
		add("cloud posture", r.ID, r.Version, r.Provider)
	}
	for _, r := range local {
		add("offline", r.ID, r.Version, r.Provider)
	}
	if len(infraRules)+len(cloud)+len(local) != 136 || len(want) != 147 {
		t.Errorf("finding definitions = %d, discovery IDs = %d", len(infraRules)+len(cloud)+len(local), len(want))
	}
	checkDiscoveryRules(t, discoverRules(t, "rules", "--format", "json"), want)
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
	// Offline GCP rules are discoverable and assess normalized snapshots.
	wantGCP := make(map[string]discoveryRule)
	for _, r := range cloudposture.Rules() {
		if r.Provider == "gcp" {
			wantGCP[r.ID] = discoveryRule{r.ID, r.Version, r.Provider}
		}
	}
	if len(wantGCP) == 0 {
		t.Fatal("no offline GCP rules")
	}
	checkDiscoveryRules(t, discoverRules(t, "rules", "--provider", "gcp", "--format", "json"), wantGCP)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshot := []byte(`{"version":1,"provider":"gcp","target":"project-one","exported_at":"2026-01-01T00:00:00Z","resources":[{"id":"bucket-one","type":"storage-bucket","facts":{"public_access":true}}]}`)
	result, err := cloudposture.Assess(snapshot, "gcp", "project-one", now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, check := range result.Checks {
		if check.RuleID == "gcp-storage-bucket-public-access" && check.State == "fail" {
			found = true
		}
	}
	if !found {
		t.Fatalf("offline GCP assessment missed expected finding: %+v", result.Checks)
	}

	// Native cloud collection configuration currently exposes only AWS.
	cfg := `version: 1
project: {name: cloud-audit, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam, aws-s3]}
infra: {aws_connection_file: aws.yaml}
authorization: {grants_file: grants.yaml, grant_id: G-CLOUD}
`
	if _, err := config.Parse([]byte(cfg)); err != nil {
		t.Fatalf("valid AWS configuration: %v", err)
	}
	gcpCfg := strings.Replace(cfg, "aws_connection_file: aws.yaml", "gcp_connection_file: gcp.yaml", 1)
	if _, err := config.Parse([]byte(gcpCfg)); err == nil || !strings.Contains(err.Error(), "gcp_connection_file") {
		t.Fatalf("native GCP connection field should be rejected, got %v", err)
	}
	if _, ok := parse([]string{"rules", "--provider", "no-such-provider"}); ok {
		t.Fatal("unknown provider parsed successfully")
	}
	for _, bad := range [][]string{{"rules", "explain", "no-such-rule"}, {"rules", "--provider", "no-such-provider"}, {"rules", "explain"},
		{"rules", "--provider"}, {"rules", "explain", "x", "--provider", "aws"}} {
		if out, code := run(bad...); code == ExitOK || out != "" {
			t.Errorf("%v accepted: %d %s", bad, code, out)
		}
	}
}
