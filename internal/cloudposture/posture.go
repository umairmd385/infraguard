// Package cloudposture evaluates normalized, offline cloud configuration facts.
// It never contacts a cloud API or reads secret values.
package cloudposture

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/strictjson"
)

const MaxSnapshot = 4 << 20
const maxResources = 10000
const maxChecks = 20000

var ErrSnapshot = errors.New("invalid normalized cloud snapshot")
var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,511}$`)

// Rule describes one supported boolean configuration fact.
type Rule struct {
	ID           string `json:"id"`
	Version      string `json:"version"`
	Provider     string `json:"provider"`
	ResourceType string `json:"resource_type"`
	Fact         string `json:"required_fact"`
	Expected     bool   `json:"expected"`
	Severity     string `json:"severity"`
	Remediation  string `json:"remediation"`
}

type ruleSpec struct {
	provider, resource, fact string
	expected                 bool
	severity, remediation    string
}

// These facts describe declared configuration. Collectors must omit facts
// they could not establish. No fact implies runtime enforcement.
var specs = []ruleSpec{
	{"azure", "storage-account", "public_blob_access", false, "high", "Disable anonymous blob access."},
	{"azure", "storage-account", "secure_transport", true, "high", "Require secure transport."},
	{"azure", "storage-account", "encryption_enabled", true, "high", "Enable storage encryption."},
	{"azure", "network-security-group", "internet_admin_ingress", false, "high", "Restrict administrative ingress."},
	{"azure", "virtual-machine", "public_management_access", false, "high", "Remove public management access."},
	{"azure", "key-vault", "public_network_access", false, "high", "Restrict public network access."},
	{"azure", "key-vault", "purge_protection", true, "medium", "Enable purge protection."},
	{"azure", "sql-server", "public_network_access", false, "high", "Restrict SQL network access."},
	{"azure", "sql-server", "auditing_enabled", true, "medium", "Enable SQL auditing."},
	{"azure", "aks-cluster", "private_api", true, "high", "Restrict API server access."},
	{"azure", "aks-cluster", "local_accounts_disabled", true, "medium", "Disable local cluster accounts."},
	{"azure", "subscription", "activity_logging", true, "medium", "Configure activity log export."},
	{"azure", "subscription", "backup_configured", true, "medium", "Configure and review backups."},
	{"azure", "role-assignment", "owner_without_justification", false, "high", "Review broad owner assignments."},
	{"azure", "public-ip", "unrestricted_ingress", false, "high", "Restrict inbound access to public addresses."},
	{"azure", "defender-plan", "protection_enabled", true, "medium", "Enable the required protection plan."},
	{"gcp", "storage-bucket", "public_access", false, "high", "Remove public bucket access."},
	{"gcp", "storage-bucket", "uniform_access", true, "medium", "Enable uniform bucket-level access."},
	{"gcp", "compute-instance", "public_management_access", false, "high", "Restrict management access."},
	{"gcp", "compute-instance", "secure_boot", true, "medium", "Enable secure boot where supported."},
	{"gcp", "firewall-rule", "internet_admin_ingress", false, "high", "Restrict administrative ingress."},
	{"gcp", "service-account", "user_managed_keys", false, "medium", "Prefer short-lived workload identity."},
	{"gcp", "iam-binding", "public_principal", false, "high", "Remove unintended public principals."},
	{"gcp", "cloud-sql", "public_ip", false, "high", "Restrict public SQL access."},
	{"gcp", "cloud-sql", "backups_enabled", true, "medium", "Enable automated backups."},
	{"gcp", "gke-cluster", "private_nodes", true, "medium", "Review private node configuration."},
	{"gcp", "gke-cluster", "legacy_authorization", false, "high", "Disable legacy authorization."},
	{"gcp", "kms-key", "rotation_configured", true, "medium", "Configure key rotation."},
	{"gcp", "project", "audit_logging", true, "medium", "Configure required audit logging."},
	{"gcp", "secret-metadata", "public_access", false, "high", "Restrict secret access."},
	{"gcp", "security-command-center", "enabled", true, "medium", "Enable the required security service."},
	{"aws", "rds-instance", "public_access", false, "high", "Disable public database access."},
	{"aws", "rds-instance", "storage_encrypted", true, "high", "Enable database storage encryption."},
	{"aws", "lambda-function", "public_function_url", false, "high", "Restrict function URL access."},
	{"aws", "ecr-repository", "tag_immutable", true, "medium", "Enable image tag immutability."},
	{"aws", "kms-key", "rotation_enabled", true, "medium", "Enable supported key rotation."},
	{"aws", "log-group", "retention_configured", true, "medium", "Set an appropriate log retention period."},
	{"aws", "eks-cluster", "public_api_unrestricted", false, "high", "Restrict public cluster API access."},
	{"aws", "ecs-task", "privileged", false, "high", "Disable privileged containers."},
	{"aws", "secret-metadata", "public_access", false, "high", "Restrict secret access."},
	{"aws", "security-hub", "enabled", true, "medium", "Enable the required security service."},
	{"aws", "guardduty", "enabled", true, "medium", "Enable threat detection."},
	{"aws", "config-recorder", "recording", true, "medium", "Enable configuration recording."},
	{"aws", "backup-plan", "backup_enabled", true, "medium", "Configure backup coverage."},
}

func Rules() []Rule {
	out := make([]Rule, 0, len(specs))
	for _, s := range specs {
		out = append(out, Rule{ID: s.provider + "-" + s.resource + "-" + strings.ReplaceAll(s.fact, "_", "-"),
			Version: "1", Provider: s.provider, ResourceType: s.resource, Fact: s.fact,
			Expected: s.expected, Severity: s.severity, Remediation: s.remediation})
	}
	return out
}

type Resource struct {
	ID    string           `json:"id"`
	Type  string           `json:"type"`
	Facts map[string]*bool `json:"facts"`
}

type Snapshot struct {
	Version    int        `json:"version"`
	Provider   string     `json:"provider"`
	Target     string     `json:"target"`
	ExportedAt time.Time  `json:"exported_at"`
	Resources  []Resource `json:"resources"`
}

// Check records the declared fact used for a decision. Unknown facts never pass.
type Check struct {
	RuleID      string `json:"rule_id"`
	Resource    string `json:"resource"`
	Fact        string `json:"fact"`
	State       string `json:"state"`
	Severity    string `json:"severity,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

type Result struct {
	Inventory     []ResourceRef `json:"inventory"`
	Checks        []Check       `json:"checks"`
	Unsupported   int           `json:"unsupported_resources"`
	Resources     int           `json:"resources"`
	OmittedChecks int           `json:"omitted_checks"`
	Incomplete    bool          `json:"incomplete"`
}

type ResourceRef struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// Assess binds a snapshot to the selected provider and target. All decisions
// describe the supplied configuration, and do not verify deployed enforcement.
func Assess(raw []byte, provider, target string, now time.Time) (Result, error) {
	if len(raw) > MaxSnapshot || !strictjson.Valid(raw) {
		return Result{}, ErrSnapshot
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var s Snapshot
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || s.Version != 1 ||
		!slices.Contains([]string{"aws", "azure", "gcp"}, provider) || s.Provider != provider ||
		s.Target != target || !safeID.MatchString(target) || output.Redact(target) != target ||
		s.ExportedAt.IsZero() || s.ExportedAt.After(now.Add(5*time.Minute)) ||
		now.Sub(s.ExportedAt) > 24*time.Hour || s.Resources == nil || len(s.Resources) > maxResources {
		return Result{}, ErrSnapshot
	}
	seen := map[string]bool{}
	for _, r := range s.Resources {
		if !safeID.MatchString(r.ID) || output.Redact(r.ID) != r.ID || seen[r.ID] ||
			!safeID.MatchString(r.Type) || output.Redact(r.Type) != r.Type || len(r.Facts) > 128 {
			return Result{}, ErrSnapshot
		}
		seen[r.ID] = true
	}
	slices.SortFunc(s.Resources, func(a, b Resource) int { return strings.Compare(a.ID, b.ID) })
	rules := Rules()
	out := Result{Checks: []Check{}, Resources: len(s.Resources), Incomplete: len(s.Resources) == 0}
	for _, r := range s.Resources {
		out.Inventory = append(out.Inventory, ResourceRef{r.ID, r.Type})
		matched := false
		for _, rule := range rules {
			if rule.Provider != provider || rule.ResourceType != r.Type {
				continue
			}
			matched = true
			if len(out.Checks) >= maxChecks {
				out.Incomplete = true
				out.OmittedChecks++
				continue
			}
			value, ok := r.Facts[rule.Fact]
			c := Check{RuleID: rule.ID, Resource: r.ID, Fact: rule.Fact, State: "unknown"}
			if !ok || value == nil {
				out.Incomplete = true
			} else if *value == rule.Expected {
				c.State = "pass"
			} else {
				c.State, c.Severity, c.Remediation = "fail", rule.Severity, rule.Remediation
			}
			out.Checks = append(out.Checks, c)
		}
		if !matched {
			out.Unsupported++
			out.Incomplete = true
		}
	}
	return out, nil
}
