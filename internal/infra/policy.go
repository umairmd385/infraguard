// Package infra implements M7–M9 least-privilege policy verification and
// offline posture evaluation for AWS (M7), Kubernetes (M8), and Docker/Host (M9).
package infra

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/findings"
	"go.yaml.in/yaml/v3"
)

func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

// sortBySeverity orders module findings critical-first so bounded Collectors
// retain highest-risk items ahead of lower-severity warnings.
func sortBySeverity(finds []findings.Finding) {
	slices.SortStableFunc(finds, func(a, b findings.Finding) int {
		return severityRank(a.Severity) - severityRank(b.Severity)
	})
}

// MaxSnapshot bounds verified offline cloud/cluster/host snapshot inputs.
const MaxSnapshot = 16 << 20

var (
	// ErrPolicyViolation reports a least-privilege check failure.
	ErrPolicyViolation = errors.New("least-privilege policy violation")
	// ErrSnapshot reports an unreadable or malformed infrastructure snapshot.
	ErrSnapshot = errors.New("invalid infrastructure snapshot")
	// ErrSnapshotStale reports a snapshot missing or exceeding max_snapshot_age.
	ErrSnapshotStale = errors.New("infrastructure snapshot is stale")
)

// SnapshotMetadata records when and from where a snapshot was collected.
type SnapshotMetadata struct {
	ExportedAt string `json:"exported_at,omitempty"`
	// Target is the account, cluster or host the snapshot was read from.
	Target string `json:"target,omitempty"`
	// Incomplete names the sections the collector could not read in full.
	Incomplete []string `json:"incomplete,omitempty"`
	Regions    []string `json:"regions,omitempty"`
	// RegionsExcluded are enabled regions a narrowed collection did not read.
	RegionsExcluded []string `json:"regions_excluded,omitempty"`
	// TrailListRead says that, although cloud_trails is incomplete, some region
	// listed its trails and every multi-region trail's status was read.
	TrailListRead bool `json:"trail_list_read,omitempty"`
	// WorldPortsComplete says that security_groups records every port open to
	// the world. Older collectors recorded a fixed list.
	WorldPortsComplete bool `json:"world_ports_complete,omitempty"`
	// PowersRecorded says that rbac_bindings records each binding's powers.
	PowersRecorded bool `json:"powers_recorded,omitempty"`
}

// CheckTarget says why a snapshot may not be evaluated for target; "" means it
// may. A snapshot that names no target is accepted only when a run has one.
func CheckTarget(snapshotTarget, target string, targets int) string {
	switch {
	case snapshotTarget == target, snapshotTarget == "" && targets <= 1:
		return ""
	case snapshotTarget == "":
		return "snapshot_target_unknown"
	}
	return "snapshot_target_mismatch"
}

// moduleCheck builds the check for one evaluated module. present maps each
// section the module reads to whether the snapshot carried it. A section that
// is absent or marked incomplete can never yield a PASS.
func moduleCheck(id, target, source string, meta *SnapshotMetadata, present map[string]bool, finds []findings.Finding) findings.Check {
	complete := true
	for section, ok := range present {
		if !ok || meta != nil && slices.Contains(meta.Incomplete, section) {
			complete = false
		}
	}
	c := findings.Check{
		ID: id, Version: "1", Target: target, State: findings.Pass,
		Completeness: findings.Complete, EndpointCoverage: findings.Unverified,
		Observations: []findings.Observation{{ID: source, Status: findings.Observed}},
	}
	if !complete {
		c.State, c.Completeness, c.Reason = findings.Unknown, findings.Partial, "snapshot_incomplete"
		c.Observations = []findings.Observation{{ID: source, Status: findings.Incomplete, Reason: "unreported"}}
	}
	for _, f := range finds {
		if f.State == findings.Fail {
			c.State = findings.Fail
			break
		}
		c.State = findings.Warning
	}
	return c
}

// CheckSnapshotFreshness enforces maxAge when configured (> 0) against exportedAt.
func CheckSnapshotFreshness(exportedAt string, maxAge time.Duration, now time.Time) error {
	if maxAge <= 0 {
		return nil
	}
	if strings.TrimSpace(exportedAt) == "" {
		return fmt.Errorf("%w: missing metadata.exported_at timestamp", ErrSnapshotStale)
	}
	ts, err := time.Parse(time.RFC3339, exportedAt)
	if err != nil {
		return fmt.Errorf("%w: invalid metadata.exported_at (%v)", ErrSnapshotStale, err)
	}
	if ts.After(now.Add(5 * time.Minute)) {
		return fmt.Errorf("%w: metadata.exported_at is in the future", ErrSnapshotStale)
	}
	if now.Sub(ts) > maxAge {
		return fmt.Errorf("%w: exported %s ago exceeds max_snapshot_age %s", ErrSnapshotStale, now.Sub(ts).Round(time.Second), maxAge)
	}
	return nil
}

//go:embed aws_readonly_policy.json
var awsReadOnlyPolicyJSON []byte

//go:embed k8s_readonly_clusterrole.yaml
var k8sReadOnlyClusterRoleYAML []byte

var allowedAWSActions = []string{
	"sts:GetCallerIdentity",
	"iam:GetAccountSummary",
	"iam:GetAccountPasswordPolicy",
	"iam:ListUsers",
	"iam:ListUserPolicies",
	"iam:GetLoginProfile",
	"iam:ListMFADevices",
	"iam:ListAccessKeys",
	"iam:ListAttachedUserPolicies",
	"iam:GetAccountAuthorizationDetails",
	"s3:ListAllMyBuckets",
	"s3:GetBucketPublicAccessBlock",
	"s3:GetAccountPublicAccessBlock",
	"s3:GetBucketPolicyStatus",
	"s3:GetBucketPolicy",
	"s3:GetEncryptionConfiguration",
	"s3:GetBucketVersioning",
	"s3:GetBucketLogging",
	"s3:GetBucketOwnershipControls",
	"s3:GetBucketAcl",
	"ec2:DescribeRegions",
	"ec2:DescribeInstances",
	"ec2:DescribeSecurityGroups",
	"ec2:DescribeNetworkInterfaces",
	"ec2:DescribeVpcs",
	"cloudtrail:DescribeTrails",
	"cloudtrail:GetTrailStatus",
}

// accountWideAWSActions have no resource-level permissions in IAM, so only
// "*" grants them.
var accountWideAWSActions = []string{
	"sts:GetCallerIdentity",
	"iam:GetAccountSummary",
	"iam:GetAccountPasswordPolicy",
	"iam:ListUsers",
	"iam:GetAccountAuthorizationDetails",
	"s3:ListAllMyBuckets",
	"s3:GetAccountPublicAccessBlock",
	"ec2:DescribeRegions",
	"ec2:DescribeInstances",
	"ec2:DescribeSecurityGroups",
	"ec2:DescribeNetworkInterfaces",
	"ec2:DescribeVpcs",
	"cloudtrail:DescribeTrails",
}

var allowedK8sResources = []string{
	"namespaces", "pods", "deployments", "statefulsets", "daemonsets", "cronjobs", "jobs", "networkpolicies", "services", "serviceaccounts",
	"ingresses", "gateways", "httproutes",
	"roles", "clusterroles", "rolebindings", "clusterrolebindings",
}

var allowedHostInspectPaths = []string{
	"/etc/docker/daemon.json",
	"/etc/ssh/sshd_config",
	"/etc/ssh/sshd_config.d",
	"/proc/*/cmdline",
	"/proc/sys/net/ipv4/ip_forward",
	"/proc/sys/kernel/kptr_restrict",
	"/proc/sys/fs/suid_dumpable",
}

// PublishedPolicies returns copies of the embedded AWS IAM and K8s RBAC
// least-privilege manifests plus allowed host inspection paths.
func PublishedPolicies() (awsJSON, k8sYAML []byte, hostPaths []string) {
	return slices.Clone(awsReadOnlyPolicyJSON), slices.Clone(k8sReadOnlyClusterRoleYAML), slices.Clone(allowedHostInspectPaths)
}

type awsPolicyDoc struct {
	Version   string `json:"Version"`
	Statement []struct {
		Sid      string   `json:"Sid"`
		Effect   string   `json:"Effect"`
		Action   []string `json:"Action"`
		Resource []string `json:"Resource"`
	} `json:"Statement"`
}

// VerifyAWSLeastPrivilege ensures raw is a strict, non-wildcard, read-only IAM policy.
func VerifyAWSLeastPrivilege(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc awsPolicyDoc
	if err := dec.Decode(&doc); err != nil || doc.Version == "" || len(doc.Statement) == 0 {
		return fmt.Errorf("%w: invalid AWS IAM policy JSON", ErrPolicyViolation)
	}
	for _, st := range doc.Statement {
		if st.Effect != "Allow" || len(st.Action) == 0 || len(st.Resource) == 0 {
			return fmt.Errorf("%w: AWS statement requires Allow, actions, and resources", ErrPolicyViolation)
		}
		for _, act := range st.Action {
			if strings.Contains(act, "*") || !slices.Contains(allowedAWSActions, act) {
				return fmt.Errorf("%w: disallowed AWS action %q", ErrPolicyViolation, act)
			}
		}
		for _, res := range st.Resource {
			if res == "*" {
				for _, act := range st.Action {
					if !slices.Contains(accountWideAWSActions, act) {
						return fmt.Errorf("%w: AWS action %q must be scoped to a resource", ErrPolicyViolation, act)
					}
				}
			} else if !strings.HasPrefix(res, "arn:aws:") {
				return fmt.Errorf("%w: overly broad AWS resource %q", ErrPolicyViolation, res)
			}
		}
	}
	return nil
}

type k8sClusterRoleDoc struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Rules []struct {
		APIGroups []string `yaml:"apiGroups"`
		Resources []string `yaml:"resources"`
		Verbs     []string `yaml:"verbs"`
	} `yaml:"rules"`
}

// VerifyK8sLeastPrivilege enforces get/list-only RBAC without secrets or exec.
func VerifyK8sLeastPrivilege(raw []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var cr k8sClusterRoleDoc
	if err := dec.Decode(&cr); err != nil || cr.Kind != "ClusterRole" || len(cr.Rules) == 0 {
		return fmt.Errorf("%w: invalid Kubernetes ClusterRole YAML", ErrPolicyViolation)
	}
	for _, rule := range cr.Rules {
		if len(rule.Resources) == 0 || len(rule.Verbs) == 0 {
			return fmt.Errorf("%w: Kubernetes rule requires resources and verbs", ErrPolicyViolation)
		}
		for _, v := range rule.Verbs {
			if v != "get" && v != "list" {
				return fmt.Errorf("%w: disallowed Kubernetes verb %q", ErrPolicyViolation, v)
			}
		}
		for _, r := range rule.Resources {
			if r == "*" || !slices.Contains(allowedK8sResources, r) {
				return fmt.Errorf("%w: disallowed Kubernetes resource %q", ErrPolicyViolation, r)
			}
		}
	}
	return nil
}

// VerifyHostReadOnlyProfile rejects any secret/key path or container mutation path.
func VerifyHostReadOnlyProfile(paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("%w: empty host profile", ErrPolicyViolation)
	}
	for _, p := range paths {
		if !slices.Contains(allowedHostInspectPaths, p) {
			return fmt.Errorf("%w: disallowed host path %q", ErrPolicyViolation, p)
		}
	}
	return nil
}
