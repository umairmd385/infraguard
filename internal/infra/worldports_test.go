package infra

import (
	"slices"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func evalVPC(t *testing.T, raw string) (findings.Check, []findings.Finding) {
	t.Helper()
	s, err := ParseAWSSnapshot([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	c, f := EvaluateAWS("123456789012", []string{"aws-vpc"}, s)
	return c[0], f
}

const worldSnap = `{"metadata":{"world_ports_complete":true},"ec2_instances":[],"security_groups":[`

func sgJSON(ports, ranges string) string {
	return `{"id":"sg-1","default_vpc":false,"ingress_world":true,"all_ports":false,"ports":` + ports + `,"port_ranges":` + ranges + `}`
}

// Data store ports open to the world must not pass.
func TestWorldOpenDataStorePortsDoNotPass(t *testing.T) {
	c, f := evalVPC(t, `{"ec2_instances":[],"security_groups":[{"id":"sg-1","default_vpc":false,"ingress_world":true,"ports":[6379,9200,27017]}]}`)
	if c.State == findings.Pass || len(f) != 3 {
		t.Fatalf("state=%s findings=%v, want not PASS and 3 findings", c.State, findingKeys(f))
	}
}

func TestWorldOpenPortsAreJudged(t *testing.T) {
	c, f := evalVPC(t, worldSnap+sgJSON(`[80,443,22,6379,8080]`,
		`[{"protocol":"tcp","from":27000,"to":27020},{"protocol":"udp","from":11211,"to":11211},{"protocol":"udp","from":53,"to":53},{"protocol":"tcp","from":79,"to":80}]`)+`]}`)
	got := map[string]string{}
	for _, x := range f {
		got[x.Key] = x.Severity
		text := x.Title + " " + x.Impact
		if !strings.Contains(text, "permits inbound traffic from the internet") || !strings.Contains(text, "NOT verified") ||
			strings.Contains(text, "exposes") || strings.Contains(x.Impact, "reachable from") {
			t.Errorf("%s overclaims: %s", x.Key, text)
		}
	}
	want := map[string]string{
		"vpc-open-admin-port:sg-1:22": "high", "vpc-open-data-port:sg-1:6379": "high",
		"vpc-open-data-port:sg-1:27017": "high", "vpc-open-data-port:sg-1:27018": "high", "vpc-open-data-port:sg-1:27019": "high",
		"vpc-open-data-port:sg-1:udp:11211": "high", "vpc-open-port:sg-1:tcp:8080": "medium", "vpc-open-port:sg-1:tcp:27000-27020": "medium",
		"vpc-open-port:sg-1:udp:53": "medium", "vpc-open-port:sg-1:tcp:79-80": "medium",
	}
	if c.State != findings.Fail || c.Completeness != findings.Complete || len(got) != len(want) {
		t.Fatalf("%s/%s %v", c.State, c.Completeness, got)
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q (%v)", k, got[k], sev, got)
		}
	}
	if keys := findingKeys(f); slices.ContainsFunc(keys, func(k string) bool { return strings.HasSuffix(k, ":443") }) {
		t.Errorf("443 is no finding: %v", keys)
	}
}

// A snapshot that records only watched ports cannot prove the rest are closed.
func TestWatchedPortsOnlySnapshotIsIncomplete(t *testing.T) {
	c, _ := evalVPC(t, `{"ec2_instances":[],"security_groups":[]}`)
	assertUnproven(t, c)
}
