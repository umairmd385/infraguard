//go:build linux && !infraguard_testchecks

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	htmlreport "github.com/umairmd385/infraguard/internal/report"
)

func TestM7ToM9EndToEndAudit(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	doc := []byte("approved offline infrastructure posture audit\n")
	write("approval.txt", string(doc))
	sum := sha256.Sum256(doc)
	docSHA := hex.EncodeToString(sum[:])

	now := time.Now().UTC().Truncate(time.Second)
	nb := now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	na := now.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")

	write("grants.yaml", `version: 1
grants:
  - id: G-AWS
    activity: cloud
    network: provider
    assets: ["123456789012"]
    activities: [aws-readonly-audit]
    not_before: "`+nb+`"
    not_after: "`+na+`"
    approved_by: "secops"
    reference: "CHG-7"
    document: "approval.txt"
    document_sha256: "`+docSHA+`"
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [prod-eks]
    activities: [k8s-readonly-audit]
    not_before: "`+nb+`"
    not_after: "`+na+`"
    approved_by: "secops"
    reference: "CHG-8"
    document: "approval.txt"
    document_sha256: "`+docSHA+`"
`)

	write("aws.json", `{
  "metadata": {"world_ports_complete":true,"regions": ["eu-west-1"]},
  "root_mfa_enabled": false, "root_access_keys_active": false, "iam_users": [], "iam_escalation_paths": [], "iam_admin_roles": [],
  "ec2_instances": [], "security_groups": [],
  "s3_buckets": [{"name": "pub-data", "public_access_block": false, "public_policy": true}],
  "cloud_trails": [{"name": "t1", "multi_region": true, "log_file_validation": true, "is_logging": true}]
}`)
	write("k8s.json", `{
  "metadata": {"powers_recorded": true},
  "workloads": [{"namespace": "prod", "name": "api", "replicas": 1, "privileged": true, "run_as_non_root": false, "host_namespace": false, "host_path_mounts": false, "automount_sa_token": false, "writable_rootfs": false, "exposed_ai_port": false, "service_account_names": ["default"]}],
  "rbac_bindings": [{"name": "dev-admin", "subject": "Group:devs", "cluster_admin": true, "system_subject": false, "wildcard_rules": false, "grants_secrets": false, "powers": []}],
  "network_policies": [{"namespace": "prod", "policy_count": 0, "default_deny_ingress": false, "default_deny_egress": false}],
  "namespaces": [{"name": "prod", "pod_security_enforce": ""}], "service_accounts": [], "ingresses": [], "gateways": [], "http_routes": [], "services": []
}`)
	write("k8s_old.json", `{"workloads": [], "rbac_bindings": [], "network_policies": []}`)
	write("host_bad.json", `{
  "containers": [],
  "docker_daemon": {"unencrypted_tcp": true, "icc_enabled": false, "no_new_privileges": false},
  "sysctl": {"kptr_restrict": 0, "suid_dumpable": 0},
  "ssh": {"permit_root_login": true, "password_authentication": false}
}`)
	write("host_clean.json", `{
  "containers": [],
  "docker_daemon": {"unencrypted_tcp": false, "icc_enabled": false, "no_new_privileges": true},
  "sysctl": {"kptr_restrict": 2, "suid_dumpable": 0},
  "ssh": {"permit_root_login": false, "password_authentication": false}
}`)

	awsCfg := write("aws.yaml", `version: 1
project: {name: aws-posture, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam, aws-s3, aws-vpc, aws-cloudtrail]}
infra: {snapshot_file: aws.json}
authorization: {grants_file: grants.yaml, grant_id: G-AWS}
reporting: {output_directory: ./reports-aws, formats: [json, html]}
`)
	k8sCfg := write("k8s.yaml", `version: 1
project: {name: k8s-posture, environment: production}
scope: {clusters: [prod-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads, k8s-rbac, k8s-network]}
infra: {snapshot_file: k8s.json}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
reporting: {output_directory: ./reports-k8s}
`)
	k8sOldCfg := write("k8s_old.yaml", `version: 1
project: {name: k8s-posture, environment: production}
scope: {clusters: [prod-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads, k8s-rbac, k8s-network]}
infra: {snapshot_file: k8s_old.json}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
reporting: {output_directory: ./reports-k8s-old}
`)
	hostBadCfg := write("host_bad.yaml", `version: 1
project: {name: host-posture, environment: production}
scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
infra: {snapshot_file: host_bad.json}
reporting: {output_directory: ./reports-host-bad}
`)
	hostCleanCfg := write("host_clean.yaml", `version: 1
project: {name: host-posture, environment: production}
scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
infra: {snapshot_file: host_clean.json}
reporting: {output_directory: ./reports-host-clean}
`)
	hostNoSnapCfg := write("host_nosnap.yaml", `version: 1
project: {name: host-posture, environment: production}
scope: {hosts: [prod-node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl, host-ssh]}
reporting: {output_directory: ./reports-host-nosnap}
`)
	cloudNoGrant := write("aws_nogrant.yaml", `version: 1
project: {name: aws-posture, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam]}
`)

	if code, _, errs := run(env(nil), "validate", "--config", cloudNoGrant); code != ExitUnauthorized {
		t.Fatalf("cloud without grant: exit %d, want %d (%s)", code, ExitUnauthorized, errs)
	}

	for name, cfgPath := range map[string]string{"aws": awsCfg, "k8s": k8sCfg, "host": hostBadCfg} {
		if code, out, errs := run(env(nil), "plan", "--config", cfgPath); code != 0 {
			t.Fatalf("%s plan failed: exit %d, out=%s, err=%s", name, code, out, errs)
		}
		code, out, errs := run(env(nil), "audit", "--config", cfgPath)
		if code != engine.ExitFindings {
			t.Fatalf("%s audit: exit %d, want %d\nout=%s\nerr=%s", name, code, engine.ExitFindings, out, errs)
		}
		repPath := extractReportPath(t, out)
		raw, err := os.ReadFile(repPath)
		if err != nil {
			t.Fatal(err)
		}
		var rep findings.Report
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Execution != "complete" || rep.Outcome != "findings" || len(rep.Findings) == 0 {
			t.Fatalf("%s unexpected report summary: exec=%s outcome=%s findings=%d", name, rep.Execution, rep.Outcome, len(rep.Findings))
		}
		if name == "aws" {
			for _, c := range rep.Checks {
				if findings.RegionScoped(c.ID) && !slices.Equal(c.Regions, []string{"eu-west-1"}) {
					t.Fatalf("%s: published regions %v", c.ID, c.Regions)
				}
			}
			htmlPath := strings.TrimSuffix(repPath, "report.json") + "report.html"
			if _, err := os.Stat(htmlPath); err != nil {
				t.Fatalf("expected HTML report alongside JSON at %s: %v", htmlPath, err)
			}
		}
	}

	// A snapshot from before the newer sections stays readable but cannot pass.
	if code, out, errs := run(env(nil), "audit", "--config", k8sOldCfg); code != engine.ExitIncomplete || !strings.Contains(out, "UNKNOWN snapshot_incomplete") {
		t.Fatalf("old k8s snapshot: exit %d\nout=%s\nerr=%s", code, out, errs)
	}

	if code, out, errs := run(env(nil), "audit", "--config", hostCleanCfg); code != 0 {
		t.Fatalf("clean host audit: exit %d, want 0\nout=%s\nerr=%s", code, out, errs)
	}

	code, out, errs := run(env(nil), "audit", "--config", hostNoSnapCfg)
	if code != engine.ExitIncomplete {
		t.Fatalf("host without snapshot: exit %d, want %d\nout=%s\nerr=%s", code, engine.ExitIncomplete, out, errs)
	}
	if !strings.Contains(out, "SKIPPED connector_unavailable") {
		t.Fatalf("expected SKIPPED connector_unavailable in output:\n%s", out)
	}
}

func extractReportPath(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(line, "report /"); ok {
			return "/" + strings.TrimSpace(p)
		}
	}
	t.Fatalf("report path missing from output:\n%s", out)
	return ""
}

func TestCrossLayerCorrelateAndStaleSnapshot(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	doc := []byte("approved attack-path correlation audit\n")
	write("approval.txt", string(doc))
	sum := sha256.Sum256(doc)
	docSHA := hex.EncodeToString(sum[:])

	now := time.Now().UTC().Truncate(time.Second)
	nb := now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	na := now.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")
	fresh := now.Add(-5 * time.Minute).Format(time.RFC3339)

	write("grants.yaml", `version: 1
grants:
  - id: G-AWS
    activity: cloud
    network: provider
    assets: ["123456789012"]
    activities: [aws-readonly-audit]
    not_before: "`+nb+`"
    not_after: "`+na+`"
    approved_by: "secops"
    reference: "CHG-7"
    document: "approval.txt"
    document_sha256: "`+docSHA+`"
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [prod-eks]
    activities: [k8s-readonly-audit]
    not_before: "`+nb+`"
    not_after: "`+na+`"
    approved_by: "secops"
    reference: "CHG-8"
    document: "approval.txt"
    document_sha256: "`+docSHA+`"
`)

	write("stale_host.json", `{"metadata":{"exported_at":"2020-01-01T00:00:00Z"},"docker_daemon":{"no_new_privileges":true},"sysctl":{"kptr_restrict":2}}`)
	staleCfg := write("stale.yaml", `version: 1
project: {name: stale-check, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon, host-sysctl]}
infra:
  snapshot_file: stale_host.json
  max_snapshot_age: 1h
reporting: {output_directory: ./reports-stale}
`)
	code, out, errs := run(env(nil), "audit", "--config", staleCfg)
	if code != engine.ExitIncomplete || !strings.Contains(out, "SKIPPED snapshot_stale") {
		t.Fatalf("expected ExitIncomplete + SKIPPED snapshot_stale, got code=%d out=%s err=%s", code, out, errs)
	}

	write("other_host.json", `{"metadata":{"exported_at":"`+fresh+`","target":"another-node"},"sysctl":{"kptr_restrict":2}}`)
	otherCfg := write("other.yaml", `version: 1
project: {name: wrong-target, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [host-sysctl]}
infra: {snapshot_file: other_host.json}
reporting: {output_directory: ./reports-other}
`)
	code, out, errs = run(env(nil), "audit", "--config", otherCfg)
	if code != engine.ExitIncomplete || !strings.Contains(out, "ERROR snapshot_target_mismatch") {
		t.Fatalf("expected ERROR snapshot_target_mismatch, got code=%d out=%s err=%s", code, out, errs)
	}

	write("aws.json", `{"metadata":{"exported_at":"`+fresh+`"},"root_mfa_enabled":true,"iam_escalation_paths":[{"principal":"ci","action":"iam:PassRole"}],"ec2_instances":[{"id":"i-1","imdsv1_enabled":true,"public_ip":true}],"security_groups":[{"id":"sg-ai","ingress_world":true,"ports":[11434]}]}`)
	write("k8s.json", `{"metadata":{"exported_at":"`+fresh+`"},"workloads":[{"namespace":"ml","name":"vllm","host_path_mounts":true,"exposed_ai_port":true}]}`)
	write("host.json", `{"metadata":{"exported_at":"`+fresh+`"},"containers":[{"name":"runner","docker_socket_mounted":true}]}`)

	awsCfg := write("aws.yaml", `version: 1
project: {name: aws-correlate, environment: production}
scope: {accounts: ["123456789012"]}
assessment: {activity: cloud, network: provider, modules: [aws-iam, aws-vpc]}
infra: {snapshot_file: aws.json, max_snapshot_age: 1h}
authorization: {grants_file: grants.yaml, grant_id: G-AWS}
reporting: {output_directory: ./reports-aws}
`)
	k8sCfg := write("k8s.yaml", `version: 1
project: {name: k8s-correlate, environment: production}
scope: {clusters: [prod-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads]}
infra: {snapshot_file: k8s.json, max_snapshot_age: 1h}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
reporting: {output_directory: ./reports-k8s}
`)
	hostCfg := write("host.yaml", `version: 1
project: {name: host-correlate, environment: production}
scope: {hosts: [node-1]}
assessment: {activity: host, network: local, modules: [docker-daemon]}
infra: {snapshot_file: host.json, max_snapshot_age: 1h}
reporting: {output_directory: ./reports-host}
`)

	var repPaths []string
	for _, cfg := range []string{awsCfg, k8sCfg, hostCfg} {
		_, aout, aerr := run(env(nil), "audit", "--config", cfg)
		if aerr != "" {
			t.Logf("audit diag: %s", aerr)
		}
		repPaths = append(repPaths, extractReportPath(t, aout))
	}

	ccode, cout, cerr := run(env(nil), "correlate", "--reports", strings.Join(repPaths, ","), "--format", "json")
	// The three inputs have gaps, so the analysis is written and exits 4.
	if ccode != engine.ExitIncomplete || !strings.Contains(cout, `"incomplete_inputs"`) {
		t.Fatalf("correlate failed: code=%d err=%s out=%s", ccode, cerr, cout)
	}
	var analysis htmlreport.AttackPathAnalysis
	if err := json.Unmarshal([]byte(cout), &analysis); err != nil {
		t.Fatalf("correlate JSON decode: %v", err)
	}
	if len(analysis.Chains) < 2 || len(analysis.Chokepoints) == 0 {
		t.Fatalf("expected >=2 chains and chokepoints, got %+v", analysis)
	}
}

func TestInfraChecksBoundFindingsAndRecordOmitted(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	doc := []byte("approved large cluster k8s posture audit\n")
	write("approval.txt", string(doc))
	sum := sha256.Sum256(doc)
	docSHA := hex.EncodeToString(sum[:])

	now := time.Now().UTC().Truncate(time.Second)
	nb := now.Add(-time.Hour).Format("2006-01-02T15:04:05Z")
	na := now.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")

	write("grants.yaml", `version: 1
grants:
  - id: G-K8S
    activity: kubernetes
    network: cluster
    assets: [large-eks]
    activities: [k8s-readonly-audit]
    not_before: "`+nb+`"
    not_after: "`+na+`"
    approved_by: "secops"
    reference: "CHG-9"
    document: "approval.txt"
    document_sha256: "`+docSHA+`"
`)

	type workload struct {
		Namespace      string `json:"namespace"`
		Name           string `json:"name"`
		Privileged     bool   `json:"privileged"`
		RunAsNonRoot   bool   `json:"run_as_non_root"`
		WritableRootFS bool   `json:"writable_rootfs,omitempty"`
	}
	var workloads []workload
	workloads = append(workloads, workload{
		Namespace:      "app",
		Name:           "low-first",
		RunAsNonRoot:   true,
		WritableRootFS: true,
	})
	for i := range findings.MaxFindingsPerCheck + 5 {
		workloads = append(workloads, workload{
			Namespace:    "prod",
			Name:         "pod-" + string(rune('a'+i/26)) + string(rune('a'+i%26)),
			Privileged:   true,
			RunAsNonRoot: true,
		})
	}
	snapRaw, err := json.Marshal(map[string]any{
		"metadata":  map[string]string{"exported_at": now.Format("2006-01-02T15:04:05Z")},
		"workloads": workloads,
	})
	if err != nil {
		t.Fatal(err)
	}
	write("k8s.json", string(snapRaw))

	k8sCfg := write("k8s.yaml", `version: 1
project: {name: k8s-bounded, environment: production}
scope: {clusters: [large-eks]}
assessment: {activity: kubernetes, network: cluster, modules: [k8s-workloads]}
infra: {snapshot_file: k8s.json, max_snapshot_age: 1h}
authorization: {grants_file: grants.yaml, grant_id: G-K8S}
reporting: {output_directory: ./reports}
`)

	code, out, errs := run(env(nil), "audit", "--config", k8sCfg)
	if code == ExitInternal {
		t.Fatalf("audit returned internal error (report rejected?): out=%s err=%s", out, errs)
	}
	repPath := extractReportPath(t, out)
	raw, err := os.ReadFile(repPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep findings.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != findings.MaxFindingsPerCheck || rep.Omitted.Findings != 6 {
		t.Fatalf("got findings=%d omitted=%d, want findings=%d omitted=6",
			len(rep.Findings), rep.Omitted.Findings, findings.MaxFindingsPerCheck)
	}
	for _, f := range rep.Findings {
		if f.Severity != "critical" {
			t.Fatalf("expected critical findings retained ahead of low-first, got %s (%s)", f.Severity, f.Key)
		}
	}
	if rep.Execution != "incomplete" || rep.Outcome != "findings" {
		t.Fatalf("got execution=%s outcome=%s, want incomplete/findings", rep.Execution, rep.Outcome)
	}
}
