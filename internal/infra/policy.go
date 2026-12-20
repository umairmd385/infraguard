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

	"go.yaml.in/yaml/v3"
)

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

// SnapshotMetadata records optional collection timestamp metadata.
type SnapshotMetadata struct {
	ExportedAt string `json:"exported_at,omitempty"`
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
	"iam:ListUsers",
	"iam:ListUserPolicies",
	"s3:ListAllMyBuckets",
	"s3:GetPublicAccessBlock",
	"s3:GetBucketPolicyStatus",
	"ec2:DescribeSecurityGroups",
	"ec2:DescribeVpcs",
	"cloudtrail:DescribeTrails",
}

var allowedK8sResources = []string{
	"namespaces", "pods", "networkpolicies",
	"roles", "clusterroles", "rolebindings", "clusterrolebindings",
}

var allowedHostInspectPaths = []string{
	"/etc/docker/daemon.json",
	"/etc/ssh/sshd_config",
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
			if res == "*" || !strings.HasPrefix(res, "arn:aws:") {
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
