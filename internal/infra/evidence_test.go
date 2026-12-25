package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
)

// checkEvidence resolves every pointer in raw and compares the copied values.
// "input", "pointer" and "count" are not fields of the item.
func checkEvidence(t *testing.T, raw []byte, list []findings.Finding) {
	t.Helper()
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	var doc any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		if len(f.Evidence) < 1 || len(f.Evidence) > 8 {
			t.Errorf("%s: %d evidence items", f.Key, len(f.Evidence))
		}
		for _, e := range f.Evidence {
			if e.Type != "snapshot_item" || e.Data["input"] != digest {
				t.Errorf("%s: type %q input %q", f.Key, e.Type, e.Data["input"])
			}
			at, ok := resolve(doc, e.Data["pointer"])
			if !ok {
				t.Errorf("%s: pointer %q does not resolve", f.Key, e.Data["pointer"])
				continue
			}
			for k, got := range e.Data {
				var v any
				found := true
				switch {
				case k == "input" || k == "pointer":
					continue
				case k == "count":
					a, isList := at.([]any)
					v, found = json.Number(strconv.Itoa(len(a))), isList
				case k == "value":
					v = at
				default:
					obj, _ := at.(map[string]any)
					if name, isAnnotation := strings.CutPrefix(k, "annotation."); isAnnotation {
						obj, _ = obj["annotations"].(map[string]any)
						v, found = obj[name]
					} else {
						v, found = obj[k]
					}
				}
				if want := evidenceValue(v); !found || got != want {
					t.Errorf("%s: %s %s = %q, snapshot has %q (present %v)", f.Key, e.Data["pointer"], k, got, want, found)
				}
			}
		}
	}
}

func resolve(doc any, pointer string) (any, bool) {
	rest, ok := strings.CutPrefix(pointer, "/")
	if !ok {
		return nil, false
	}
	for _, token := range strings.Split(rest, "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch v := doc.(type) {
		case map[string]any:
			if doc, ok = v[token]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(token)
			if err != nil || i < 0 || i >= len(v) {
				return nil, false
			}
			doc = v[i]
		default:
			return nil, false
		}
	}
	return doc, true
}

// evidenceValue formats a snapshot value as evidence copies it. A port range
// is protocol:from-to.
func evidenceValue(v any) string {
	switch v := v.(type) {
	case []any:
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = evidenceValue(x)
		}
		return strings.Join(parts, ",")
	case map[string]any:
		return fmt.Sprintf("%v:%v-%v", v["protocol"], v["from"], v["to"])
	default:
		return fmt.Sprint(v)
	}
}

// wantPrefixes fails unless the keys' prefixes (before the first ':') are exactly these.
func wantPrefixes(t *testing.T, list []findings.Finding, want ...string) {
	t.Helper()
	var got []string
	for _, f := range list {
		prefix, _, _ := strings.Cut(f.Key, ":")
		got = append(got, prefix)
	}
	slices.Sort(got)
	got = slices.Compact(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("finding prefixes = %v, want %v", got, want)
	}
}

// Every aws rule fires. sg-all and sg-range give many findings from one group.
const fullAWSSnapshot = `{
	"root_mfa_enabled": false,
	"root_access_keys_active": true,
	"iam_users": [{"name": "dev", "wildcard_admin": false}, {"name": "ci-bot", "wildcard_admin": true}],
	"iam_escalation_paths": [{"principal": "ci-deploy", "action": "iam:PassRole"}],
	"iam_admin_roles": ["AWSReservedSSO_Admin_abc", "deployer"],
	"s3_buckets": [{"name": "corp-artifacts", "public_access_block": false, "public_policy": true}],
	"security_groups": [
		{"id": "sg-closed", "default_vpc": false, "ingress_world": false, "all_ports": false, "ports": [], "port_ranges": []},
		{"id": "sg-all", "default_vpc": true, "ingress_world": true, "all_ports": true, "ports": [], "port_ranges": [],
		 "interfaces": 0},
		{"id": "sg-range", "default_vpc": false, "ingress_world": true, "all_ports": false, "ports": [22, 8000],
		 "port_ranges": [{"protocol": "tcp", "from": 0, "to": 65535}, {"protocol": "udp", "from": 3389, "to": 3389}],
		 "interfaces": 2, "public_interfaces": 1}
	],
	"ec2_instances": [
		{"id": "i-private", "imdsv1_enabled": true, "public_ip": false},
		{"id": "i-public", "imdsv1_enabled": true, "public_ip": true}
	],
	"cloud_trails": [
		{"name": "t1", "multi_region": false, "log_file_validation": false, "is_logging": true},
		{"name": "t2", "multi_region": true, "log_file_validation": true, "is_logging": false},
		{"name": "t3", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t4", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t5", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t6", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t7", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t8", "multi_region": false, "log_file_validation": true, "is_logging": true},
		{"name": "t9", "multi_region": false, "log_file_validation": true, "is_logging": true}
	]
}`

var awsModules = []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}

func TestAWSFindingsCarryEvidence(t *testing.T) {
	raw := []byte(fullAWSSnapshot)
	snap, err := ParseAWSSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateAWS("123456789012", awsModules, snap)
	wantPrefixes(t, finds, "root-mfa-disabled", "root-access-keys-present", "iam-wildcard-admin",
		"iam-escalation-path", "iam-admin-role", "s3-public-access-block-missing", "s3-public-policy",
		"vpc-open-all-ports", "vpc-open-admin-port", "vpc-open-ai-port", "vpc-open-data-port",
		"vpc-open-port", "vpc-default-open", "aws-ec2-imdsv1-enabled",
		"cloudtrail-validation-disabled", "cloudtrail-not-multiregion")
	checkEvidence(t, raw, finds)

	for _, f := range finds {
		for _, e := range f.Evidence {
			if !e.ObservedAt.IsZero() {
				t.Fatalf("%s: observed at %v without exported_at", f.Key, e.ObservedAt)
			}
		}
		// What the rule read is copied even when it is false.
		if f.Key == "aws-ec2-imdsv1-enabled:i-private" && f.Evidence[0].Data["public_ip"] != "false" {
			t.Fatalf("%s: %v", f.Key, f.Evidence[0].Data)
		}
		if f.Key == "cloudtrail-not-multiregion" {
			if len(f.Evidence) != 8 || f.Evidence[0].Data["pointer"] != "/cloud_trails" || f.Evidence[0].Data["count"] != "9" {
				t.Fatalf("%s: %d items, first %v", f.Key, len(f.Evidence), f.Evidence[0].Data)
			}
		}
	}

	dated := []byte(`{"metadata":{"exported_at":"2026-12-24T09:00:00Z"},` + fullAWSSnapshot[1:])
	snap, err = ParseAWSSnapshot(dated)
	if err != nil {
		t.Fatal(err)
	}
	_, finds = EvaluateAWS("123456789012", awsModules, snap)
	checkEvidence(t, dated, finds)
	want := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	for _, f := range finds {
		for _, e := range f.Evidence {
			if !e.ObservedAt.Equal(want) {
				t.Fatalf("%s: observed at %v", f.Key, e.ObservedAt)
			}
		}
	}
}

func TestHostFindingsCarryEvidence(t *testing.T) {
	raw := []byte(`{
		"docker_daemon": {"unencrypted_tcp": true, "icc_enabled": true, "no_new_privileges": false},
		"containers": [
			{"name": "ok", "privileged": false, "docker_socket_mounted": false},
			{"name": "runner", "privileged": false, "docker_socket_mounted": true}
		],
		"sysctl": {"ip_forward": 1, "kptr_restrict": 0, "suid_dumpable": 2},
		"ssh": {"permit_root_login": true, "password_authentication": true}
	}`)
	snap, err := ParseHostSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateHost("prod-node-1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, snap)
	wantPrefixes(t, finds, "docker-unencrypted-tcp", "docker-icc-enabled", "docker-no-new-privs-missing",
		"docker-socket-mounted", "host-insecure-sysctl", "host-ssh-root-login", "host-ssh-password-auth")
	checkEvidence(t, raw, finds)
}

func TestSourceItemRefusedIsNil(t *testing.T) {
	if got := (source{}).item("", nil); got != nil {
		t.Fatalf("%v", got)
	}
}

// A key the snapshot does not have is not copied, although the rule read its
// zero value.
func TestEvidenceOmitsAbsentFields(t *testing.T) {
	raw := []byte(`{
		"s3_buckets": [{"name": "b"}, {"public_policy": true}],
		"security_groups": [
			{"ingress_world": true, "ports": [22]},
			{"id": "sg-2", "ingress_world": true, "port_ranges": null, "all_ports": true, "interfaces": 1, "public_interfaces": 0}
		],
		"ec2_instances": [{"imdsv1_enabled": true}],
		"cloud_trails": [{"name": "t"}, {}]
	}`)
	snap, err := ParseAWSSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds := EvaluateAWS("123456789012", awsModules, snap)
	wantPrefixes(t, finds, "s3-public-access-block-missing", "s3-public-policy", "vpc-open-admin-port",
		"vpc-open-all-ports", "aws-ec2-imdsv1-enabled", "cloudtrail-validation-disabled", "cloudtrail-not-multiregion")
	checkEvidence(t, raw, finds)
	for _, f := range finds {
		if f.Key == "vpc-open-all-ports:sg-2" && f.Evidence[0].Data["public_interfaces"] != "0" {
			t.Fatalf("%s: %v", f.Key, f.Evidence[0].Data)
		}
	}

	raw = []byte(`{
		"docker_daemon": {"unencrypted_tcp": true},
		"containers": [{"name": "a", "privileged": true}, {"docker_socket_mounted": true}],
		"sysctl": {"kptr_restrict": 0},
		"ssh": {"permit_root_login": true}
	}`)
	host, err := ParseHostSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, finds = EvaluateHost("h1", []string{"docker-daemon", "host-sysctl", "host-ssh"}, host)
	wantPrefixes(t, finds, "docker-unencrypted-tcp", "docker-no-new-privs-missing", "docker-socket-mounted",
		"host-insecure-sysctl", "host-ssh-root-login")
	checkEvidence(t, raw, finds)
}
