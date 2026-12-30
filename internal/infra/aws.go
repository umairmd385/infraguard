package infra

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/findings"
)

// AWSSnapshot holds read-only posture metadata exported for one AWS account (M7).
type AWSSnapshot struct {
	IAMPosture                 *IAMPosture       `json:"iam_posture,omitempty"`
	Metadata                   *SnapshotMetadata `json:"metadata,omitempty"`
	S3AccountPublicAccessBlock *bool             `json:"s3_account_public_access_block,omitempty"`
	RootMFAEnabled             *bool             `json:"root_mfa_enabled"`
	RootAccessKeysActive       *bool             `json:"root_access_keys_active"`
	IAMUsers                   []struct {
		Name          string `json:"name"`
		WildcardAdmin bool   `json:"wildcard_admin"`
	} `json:"iam_users"`
	IAMEscalationPaths []struct {
		Principal string `json:"principal"`
		Action    string `json:"action"`
	} `json:"iam_escalation_paths,omitempty"`
	// IAMAdminRoles names roles with administrator access, service-linked
	// ones excepted. Older snapshots lack it.
	IAMAdminRoles []string `json:"iam_admin_roles,omitempty"`
	// IAMRoleTrust says which Kubernetes service accounts the trust policy of
	// an administrator or escalating role allows. Older snapshots lack it.
	IAMRoleTrust []struct {
		Role string `json:"role"`
		// Subjects are sub claim patterns of the web identity statements.
		Subjects []string `json:"subjects"`
		// Unevaluated means part of the policy could not be judged.
		Unevaluated *bool `json:"unevaluated"`
	} `json:"iam_role_trust,omitempty"`
	EC2Instances []struct {
		ID            string `json:"id"`
		IMDSv1Enabled bool   `json:"imdsv1_enabled"`
		PublicIP      bool   `json:"public_ip,omitempty"`
	} `json:"ec2_instances,omitempty"`
	S3Buckets      []S3Bucket `json:"s3_buckets"`
	SecurityGroups []struct {
		ID           string `json:"id"`
		DefaultVPC   bool   `json:"default_vpc"`
		IngressWorld bool   `json:"ingress_world"`
		// Ports are single TCP ports open to the world; PortRanges holds TCP
		// ranges and everything UDP.
		Ports      []int       `json:"ports"`
		PortRanges []PortRange `json:"port_ranges,omitempty"`
		AllPorts   bool        `json:"all_ports,omitempty"`
		// Network interfaces using the group; nil when they could not be read.
		Interfaces       *int `json:"interfaces,omitempty"`
		PublicInterfaces int  `json:"public_interfaces,omitempty"`
	} `json:"security_groups"`
	CloudTrails []struct {
		Name              string `json:"name"`
		MultiRegion       bool   `json:"multi_region"`
		LogFileValidation bool   `json:"log_file_validation"`
		IsLogging         bool   `json:"is_logging"`
	} `json:"cloud_trails"`

	unproven map[string]bool
	src      source
}

// S3Bucket records directly observed bucket settings. Nil means unread.
type S3Bucket struct {
	Name                 string `json:"name"`
	PublicAccessBlock    *bool  `json:"public_access_block"`
	PublicPolicy         *bool  `json:"public_policy"`
	Region               string `json:"region,omitempty"`
	EncryptionConfigured *bool  `json:"encryption_configured,omitempty"`
	VersioningEnabled    *bool  `json:"versioning_enabled,omitempty"`
	LoggingEnabled       *bool  `json:"logging_enabled,omitempty"`
	BucketOwnerEnforced  *bool  `json:"bucket_owner_enforced,omitempty"`
	ACLPublicGrants      *bool  `json:"acl_public_grants,omitempty"`
	PolicyPresent        *bool  `json:"policy_present,omitempty"`
}

// ParseAWSSnapshot strictly decodes an offline AWS snapshot JSON blob.
func ParseAWSSnapshot(raw []byte) (AWSSnapshot, error) {
	if len(raw) > MaxSnapshot {
		return AWSSnapshot{}, fmt.Errorf("%w: snapshot exceeds size limit", ErrSnapshot)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s AWSSnapshot
	if err := dec.Decode(&s); err != nil {
		return AWSSnapshot{}, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return AWSSnapshot{}, fmt.Errorf("%w: trailing JSON data", ErrSnapshot)
	}
	s.src = newSource(raw, s.Metadata)
	s.unproven = unprovenSections(s.src.doc, awsRequired)
	return s, nil
}

// Roles of IAM Identity Center are managed by AWS, so administrator access on
// one is no finding. The check notes them for correlate.
const ssoReservedPrefix = "AWSReservedSSO_"

// AdminRoleObservation prefixes the observation of such a role.
const AdminRoleObservation = "iam-admin-role:"

var observableRole = regexp.MustCompile(`^AWSReservedSSO_[A-Za-z0-9_.-]{1,93}$`)

// observeSSOAdmins notes what fits: a role whose name an observation cannot
// carry, or one beyond the limit, is left out.
func observeSSOAdmins(c *findings.Check, roles []string) {
	for _, role := range roles {
		o := findings.Observation{ID: AdminRoleObservation + role, Status: findings.Observed}
		if observableRole.MatchString(role) && len(c.Observations) < findings.MaxObservations && !slices.Contains(c.Observations, o) {
			c.Observations = append(c.Observations, o)
		}
	}
}

// EvaluateAWS produces deterministic findings for selected M7 AWS modules.
func EvaluateAWS(accountID string, modules []string, snap AWSSnapshot) ([]findings.Check, []findings.Finding) {
	var checks []findings.Check
	var out []findings.Finding
	asset := findings.Asset{Kind: "aws_account", Name: accountID}

	var regions, excluded []string
	if snap.Metadata != nil {
		excluded = slices.Sorted(slices.Values(snap.Metadata.RegionsExcluded))
		regions = slices.Sorted(slices.Values(snap.Metadata.Regions))
	}

	addCheck := func(id string, present map[string]bool, modFinds []findings.Finding) {
		sortBySeverity(modFinds)
		c := moduleCheck(id, accountID, "snapshot:aws", snap.Metadata, without(present, snap.unproven), modFinds)
		if findings.RegionScoped(id) {
			c.Regions, c.RegionsExcluded = regions, excluded
		}
		checks = append(checks, c)
		out = append(out, modFinds...)
	}

	if slices.Contains(modules, "aws-iam") {
		var mf []findings.Finding
		if snap.RootMFAEnabled != nil && !*snap.RootMFAEnabled {
			if f, err := findings.New(findings.Input{
				CheckID: "aws.iam", CheckVersion: "1", Key: "root-mfa-disabled", Asset: asset,
				State: findings.Fail, Severity: "critical", Confidence: "high",
				Title:        "AWS root user MFA is disabled",
				Impact:       "Compromised root credentials allow unrestricted control over the AWS account.",
				Verification: "Enable hardware or virtual MFA on root user and re-export AWS IAM posture.",
				Evidence:     snap.src.item("/root_mfa_enabled", map[string]string{"value": "false"}),
				Remediation:  findings.Remediation{General: "Enable MFA on the AWS root user and avoid routine root usage."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		if snap.RootAccessKeysActive != nil && *snap.RootAccessKeysActive {
			if f, err := findings.New(findings.Input{
				CheckID: "aws.iam", CheckVersion: "1", Key: "root-access-keys-present", Asset: asset,
				State: findings.Fail, Severity: "critical", Confidence: "high",
				Title:        "Active AWS root access keys exist",
				Impact:       "Long-lived root API keys bypass MFA and grant full account privileges.",
				Verification: "Delete root access keys in IAM console and confirm zero keys remain.",
				Evidence:     snap.src.item("/root_access_keys_active", map[string]string{"value": "true"}),
				Remediation:  findings.Remediation{General: "Delete active root access keys and use short-lived IAM roles."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		if snap.IAMPosture != nil {
			for i, p := range snap.IAMPosture.Principals {
				if p.Kind != "user" {
					continue
				}
				add := func(signal, title, severity, guidance string) {
					if f, err := findings.New(findings.Input{
						CheckID: "aws.iam", CheckVersion: "1", Key: "iam-credential:" + p.ARN + ":" + signal,
						Asset: asset, State: findings.Warning, Severity: severity, Confidence: "high",
						Title:        title + " for " + p.ARN,
						Impact:       "IAM user credentials require appropriate protection and regular review.",
						Verification: "Review the current IAM user credential configuration.",
						Evidence:     snap.src.item(at("/iam_posture/principals", i), map[string]string{"arn": p.ARN, "signal": signal}),
						Remediation:  findings.Remediation{General: guidance},
					}); err == nil {
						mf = append(mf, f)
					}
				}
				if p.ConsoleAccess != nil && *p.ConsoleAccess && p.MFADevices != nil && *p.MFADevices == 0 {
					add("console-without-mfa", "Console user has no registered MFA device", "high", "Require MFA for console access or remove the login profile.")
				}
				if p.OldActiveKeys != nil && *p.OldActiveKeys > 0 {
					add("old-active-key", "User has an active access key older than 90 days", "medium", "Review key usage and replace long-lived keys with temporary credentials where possible.")
				}
			}
			for i, o := range snap.IAMPosture.Observations {
				if o.Signal != "wildcard-admin" && o.Signal != "wildcard-action" && o.Signal != "wildcard-resource" && o.Signal != "broad-trust" && o.Signal != "sensitive-action" {
					continue
				}
				severity := "medium"
				if o.Signal == "wildcard-admin" || o.Signal == "broad-trust" {
					severity = "high"
				}
				if f, err := findings.New(findings.Input{
					CheckID: "aws.iam", CheckVersion: "1", Key: "iam-observed:" + o.Principal + ":" + o.Policy + ":" + o.Signal,
					Asset: asset, State: findings.Warning, Severity: severity, Confidence: "medium",
					Title:        "IAM policy observation " + o.Signal + " for " + o.Principal,
					Impact:       "A policy statement may grant broad or sensitive access. Conditions and other policy layers can restrict access.",
					Verification: "Review the policy and all applicable denies, boundaries, session and organization controls.",
					Evidence:     snap.src.item(at("/iam_posture/observations", i), map[string]string{"principal": o.Principal, "policy": o.Policy, "signal": o.Signal}),
					Remediation:  findings.Remediation{General: "Scope actions, resources and trust principals to the minimum required."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}

		for i, u := range snap.IAMUsers {
			if u.WildcardAdmin {
				if f, err := findings.New(findings.Input{
					CheckID: "aws.iam", CheckVersion: "1", Key: "iam-wildcard-admin:" + u.Name, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "IAM user " + u.Name + " has wildcard administrator permissions",
					Impact:       "Wildcard privileges enable full lateral escalation and resource modification.",
					Verification: "Review attached/inline IAM policies for user " + u.Name + ".",
					Evidence:     snap.src.item(at("/iam_users", i), map[string]string{"name": u.Name, "wildcard_admin": "true"}),
					Remediation: findings.Remediation{
						General:          "Replace wildcard IAM policies with least-privilege scoped roles.",
						PlatformSpecific: command("aws iam list-attached-user-policies --user-name "+u.Name+" && aws iam detach-user-policy ...", u.Name),
					},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		for i, ep := range snap.IAMEscalationPaths {
			if f, err := findings.New(findings.Input{
				CheckID: "aws.iam", CheckVersion: "1", Key: "iam-escalation-path:" + ep.Principal + ":" + ep.Action, Asset: asset,
				State: findings.Fail, Severity: "high", Confidence: "high",
				Title:        "IAM principal " + ep.Principal + " has privilege escalation edge " + ep.Action,
				Impact:       "Indirect IAM edges (PassRole, CreatePolicyVersion, unconstrained AssumeRole) let compromised roles escalate to admin.",
				Verification: "Inspect IAM trust and inline/managed policy permissions for " + ep.Principal + " around " + ep.Action + ".",
				Evidence:     snap.src.item(at("/iam_escalation_paths", i), map[string]string{"principal": ep.Principal, "action": ep.Action}),
				Remediation: findings.Remediation{
					General:          "Constrain " + ep.Action + " with explicit Resource ARNs, iam:PassedToService conditions, or sts:ExternalId.",
					PlatformSpecific: []string{"Terraform: restrict aws_iam_policy_document actions/resources and enforce iam:PassedToService conditions"},
				},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		// An admin role is normally intended: it is listed so that correlate can
		// link it to a workload that assumes it.
		for i, role := range snap.IAMAdminRoles {
			if strings.HasPrefix(role, ssoReservedPrefix) {
				continue
			}
			if f, err := findings.New(findings.Input{
				CheckID: "aws.iam", CheckVersion: "1", Key: "iam-admin-role:" + role, Asset: asset,
				State: findings.Warning, Severity: "info", Confidence: "high",
				Title:        "IAM role " + role + " has administrator access",
				Impact:       "Whatever can assume this role controls the account.",
				Verification: "Review the trust policy and attached policies of role " + role + ".",
				Evidence:     snap.src.item(at("/iam_admin_roles", i), map[string]string{"value": role}),
				Remediation:  findings.Remediation{General: "Confirm that every principal trusted by this role needs administrator access."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		iamSections := map[string]bool{
			"root_mfa_enabled": snap.RootMFAEnabled != nil, "root_access_keys_active": snap.RootAccessKeysActive != nil,
			"iam_users": snap.IAMUsers != nil, "iam_escalation_paths": snap.IAMEscalationPaths != nil,
			"iam_admin_roles": snap.IAMAdminRoles != nil,
		}
		if snap.IAMPosture != nil || snap.Metadata != nil && slices.Contains(snap.Metadata.Incomplete, "iam_posture") {
			iamSections["iam_posture"] = snap.IAMPosture != nil
		}
		addCheck("aws.iam", iamSections, mf)
		observeSSOAdmins(&checks[len(checks)-1], snap.IAMAdminRoles)
		for _, t := range snap.IAMRoleTrust {
			checks[len(checks)-1].RoleTrust = append(checks[len(checks)-1].RoleTrust, findings.RoleTrust{
				Role: t.Role, Subjects: t.Subjects,
				Unevaluated: t.Unevaluated == nil || *t.Unevaluated || t.Subjects == nil,
			})
		}
	}

	if slices.Contains(modules, "aws-s3") {
		var mf []findings.Finding
		if snap.S3AccountPublicAccessBlock != nil && !*snap.S3AccountPublicAccessBlock {
			if f, err := findings.New(findings.Input{
				CheckID: "aws.s3", CheckVersion: "1", Key: "s3-account-public-block-incomplete", Asset: asset,
				State: findings.Warning, Severity: "high", Confidence: "high",
				Title:        "Account S3 public access block is incomplete",
				Impact:       "Account settings do not enable all four public access blocks.",
				Verification: "Review the account public access block settings.",
				Evidence:     snap.src.item("/s3_account_public_access_block", map[string]string{"all_enabled": "false"}),
				Remediation:  findings.Remediation{General: "Enable all four account public access block settings after reviewing dependencies."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		for i, b := range snap.S3Buckets {
			if b.PublicAccessBlock != nil && !*b.PublicAccessBlock {
				if f, err := findings.New(findings.Input{
					CheckID: "aws.s3", CheckVersion: "1", Key: "s3-public-access-block-missing:" + b.Name, Asset: asset,
					State: findings.Fail, Severity: "high", Confidence: "high",
					Title:        "S3 bucket " + b.Name + " lacks Public Access Block",
					Impact:       "Accidental ACL or policy changes may expose bucket objects publicly.",
					Verification: "Check GetPublicAccessBlock for bucket " + b.Name + ".",
					Evidence:     snap.src.item(at("/s3_buckets", i), map[string]string{"name": b.Name, "public_access_block": "false"}),
					Remediation:  findings.Remediation{General: "Enable all four S3 Public Access Block settings at account and bucket level."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			if b.PublicPolicy != nil && *b.PublicPolicy {
				if f, err := findings.New(findings.Input{
					CheckID: "aws.s3", CheckVersion: "1", Key: "s3-public-policy:" + b.Name, Asset: asset,
					State: findings.Fail, Severity: "critical", Confidence: "high",
					Title:        "S3 bucket " + b.Name + " permits public policy access",
					Impact:       "Unauthenticated principals may read or alter bucket contents.",
					Verification: "Inspect GetBucketPolicyStatus for bucket " + b.Name + ".",
					Evidence:     snap.src.item(at("/s3_buckets", i), map[string]string{"name": b.Name, "public_policy": "true"}),
					Remediation:  findings.Remediation{General: "Restrict S3 bucket policy principals to explicit IAM roles or VPC endpoints."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
			for _, rule := range []struct {
				id, field, title, impact, remedy string
				value                            *bool
				bad                              bool
				severity                         string
			}{
				{"s3-encryption-config-missing", "encryption_configured", "has no explicit default encryption configuration", "The bucket has no explicit encryption configuration. S3 may still apply its default encryption.", "Configure the required default encryption algorithm and key policy.", b.EncryptionConfigured, false, "medium"},
				{"s3-versioning-disabled", "versioning_enabled", "has versioning disabled", "Overwrites or deletions may be difficult to recover.", "Enable versioning where recovery requirements warrant it.", b.VersioningEnabled, false, "medium"},
				{"s3-logging-disabled", "logging_enabled", "has server access logging disabled", "Bucket access investigation may lack server access logs.", "Configure access logging or verify equivalent approved monitoring.", b.LoggingEnabled, false, "medium"},
				{"s3-owner-enforcement-disabled", "bucket_owner_enforced", "has ACLs enabled", "Object ownership can depend on ACL configuration.", "Review compatibility and enable Bucket owner enforced ownership where appropriate.", b.BucketOwnerEnforced, false, "medium"},
				{"s3-public-acl-grant", "acl_public_grants", "has a public ACL grant", "The ACL grants a global group access. Public access blocks may prevent its use.", "Remove public ACL grants and review account and bucket public access settings.", b.ACLPublicGrants, true, "high"},
			} {
				if rule.value == nil || *rule.value != rule.bad {
					continue
				}
				if f, err := findings.New(findings.Input{
					CheckID: "aws.s3", CheckVersion: "1", Key: rule.id + ":" + b.Name, Asset: asset,
					State: findings.Warning, Severity: rule.severity, Confidence: "high",
					Title: "S3 bucket " + b.Name + " " + rule.title, Impact: rule.impact,
					Verification: "Review the corresponding bucket setting for " + b.Name + ".",
					Evidence:     snap.src.item(at("/s3_buckets", i), map[string]string{"name": b.Name, rule.field: strconv.FormatBool(rule.bad)}),
					Remediation:  findings.Remediation{General: rule.remedy},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		present := map[string]bool{"s3_buckets": snap.S3Buckets != nil}
		if snap.S3AccountPublicAccessBlock != nil || snap.Metadata != nil && slices.Contains(snap.Metadata.Incomplete, "s3_account_public_access_block") {
			present["s3_account_public_access_block"] = snap.S3AccountPublicAccessBlock != nil
		}
		addCheck("aws.s3", present, mf)
	}

	if slices.Contains(modules, "aws-vpc") {
		var mf []findings.Finding
		unproven := snap.unproven["security_groups"]
		for i, sg := range snap.SecurityGroups {
			if sg.IngressWorld {
				first := len(mf)
				// One item, shared by every finding of the group.
				fields := map[string]string{
					"id": sg.ID, "default_vpc": strconv.FormatBool(sg.DefaultVPC), "ingress_world": "true",
					"ports": joinPorts(sg.Ports), "port_ranges": joinRanges(sg.PortRanges), "all_ports": strconv.FormatBool(sg.AllPorts),
				}
				if sg.Interfaces != nil {
					fields["interfaces"] = strconv.Itoa(*sg.Interfaces)
					fields["public_interfaces"] = strconv.Itoa(sg.PublicInterfaces)
				}
				ev := snap.src.item(at("/security_groups", i), fields)
				if sg.AllPorts {
					if f, err := findings.New(findings.Input{
						CheckID: "aws.vpc", CheckVersion: "1", Key: "vpc-open-all-ports:" + sg.ID, Asset: asset,
						State: findings.Fail, Severity: "critical", Confidence: "high",
						Title:        "Security group " + sg.ID + " permits inbound traffic from the internet on every port",
						Impact:       openIngress + " It covers every TCP port or all protocols, including administration and data store ports.",
						Verification: "Verify DescribeSecurityGroups ingress rules on " + sg.ID + ".",
						Evidence:     ev,
						Remediation:  findings.Remediation{General: "Replace the all-traffic rule with rules for the specific ports and sources required."},
					}); err == nil {
						mf = append(mf, f)
					}
				}
				var spans []PortRange
				for _, p := range sg.Ports {
					if !sg.AllPorts {
						spans = append(spans, PortRange{Protocol: "tcp", From: p, To: p})
					}
				}
				spans = append(spans, sg.PortRanges...)
				finds, ok := portFindings(asset, sg.ID, sg.Ports, spans, ev)
				mf = append(mf, finds...)
				unproven = unproven || !ok
				if sg.DefaultVPC {
					if f, err := findings.New(findings.Input{
						CheckID: "aws.vpc", CheckVersion: "1", Key: "vpc-default-open:" + sg.ID, Asset: asset,
						State: findings.Warning, Severity: "medium", Confidence: "medium",
						Title:        "Default VPC security group " + sg.ID + " permits inbound traffic from the internet",
						Impact:       openIngress + " Workloads launched in the default VPC inherit this rule.",
						Verification: "Review default VPC usage and security group rules.",
						Evidence:     ev,
						Remediation:  findings.Remediation{General: "Retire unused default VPC ingress rules and deploy workloads into custom private subnets."},
					}); err == nil {
						mf = append(mf, f)
					}
				}
				noteAttachment(mf[first:], sg.Interfaces, sg.PublicInterfaces)
			}
		}
		for i, inst := range snap.EC2Instances {
			if inst.IMDSv1Enabled {
				sev := "high"
				if inst.PublicIP {
					sev = "critical"
				}
				if f, err := findings.New(findings.Input{
					CheckID: "aws.vpc", CheckVersion: "1", Key: "aws-ec2-imdsv1-enabled:" + inst.ID, Asset: asset,
					State: findings.Fail, Severity: sev, Confidence: "high",
					Title:  "EC2 instance " + inst.ID + " permits IMDSv1 (HttpTokens optional)",
					Impact: "Any SSRF or open reverse proxy on the instance can steal temporary IAM role credentials via http://169.254.169.254/.",
					Verification: verification("Check MetadataOptions.HttpTokens on the instance named above.",
						"Run aws ec2 describe-instances --instance-ids "+inst.ID+" --query 'Reservations[].Instances[].MetadataOptions'.", inst.ID),
					Evidence: snap.src.item(at("/ec2_instances", i), map[string]string{"id": inst.ID, "imdsv1_enabled": "true", "public_ip": strconv.FormatBool(inst.PublicIP)}),
					Remediation: findings.Remediation{
						General:          "Require IMDSv2 session tokens (HttpTokens: required) on every EC2 instance.",
						PlatformSpecific: command("aws ec2 modify-instance-metadata-options --instance-id "+inst.ID+" --http-tokens required --http-endpoint enabled", inst.ID),
					},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		// A snapshot from a collector that recorded only selected ports says
		// nothing about the others.
		addCheck("aws.vpc", map[string]bool{
			"security_groups": snap.SecurityGroups != nil && !unproven, "ec2_instances": snap.EC2Instances != nil,
			"world_ports": snap.Metadata != nil && snap.Metadata.WorldPortsComplete,
		}, mf)
	}

	if slices.Contains(modules, "aws-cloudtrail") {
		var mf []findings.Finding
		hasMultiRegionLogging := false
		for i, tr := range snap.CloudTrails {
			if tr.IsLogging && tr.MultiRegion {
				hasMultiRegionLogging = true
			}
			if !tr.LogFileValidation {
				if f, err := findings.New(findings.Input{
					CheckID: "aws.cloudtrail", CheckVersion: "1", Key: "cloudtrail-validation-disabled:" + tr.Name, Asset: asset,
					State: findings.Warning, Severity: "medium", Confidence: "high",
					Title:        "CloudTrail " + tr.Name + " has log file integrity validation disabled",
					Impact:       "Tampering or deletion of delivered CloudTrail logs cannot be detected cryptographically.",
					Verification: "Check LogFileValidationEnabled on trail " + tr.Name + ".",
					Evidence:     snap.src.item(at("/cloud_trails", i), map[string]string{"name": tr.Name, "log_file_validation": "false"}),
					Remediation:  findings.Remediation{General: "Enable CloudTrail log file validation."},
				}); err == nil {
					mf = append(mf, f)
				}
			}
		}
		// An unread trail list says nothing about whether a trail is logging.
		if !hasMultiRegionLogging && snap.CloudTrails != nil && (snap.Metadata == nil || !slices.Contains(snap.Metadata.Incomplete, "cloud_trails") || snap.Metadata.TrailListRead) {
			// The list's length, then the first trails read; 8 items at most.
			ev := snap.src.item("/cloud_trails", map[string]string{"count": strconv.Itoa(len(snap.CloudTrails))})
			for i, tr := range snap.CloudTrails[:min(len(snap.CloudTrails), 7)] {
				ev = append(ev, snap.src.item(at("/cloud_trails", i), map[string]string{
					"name": tr.Name, "multi_region": strconv.FormatBool(tr.MultiRegion), "is_logging": strconv.FormatBool(tr.IsLogging),
				})...)
			}
			if f, err := findings.New(findings.Input{
				CheckID: "aws.cloudtrail", CheckVersion: "1", Key: "cloudtrail-not-multiregion", Asset: asset,
				State: findings.Fail, Severity: "high", Confidence: "high",
				Title:        "No active multi-region CloudTrail is logging",
				Impact:       "API activity in unmonitored AWS regions leaves blind spots during incident investigation.",
				Verification: "Verify DescribeTrails shows at least one active multi-region trail.",
				Evidence:     ev,
				Remediation:  findings.Remediation{General: "Configure an organization or account-wide multi-region CloudTrail with logging enabled."},
			}); err == nil {
				mf = append(mf, f)
			}
		}
		addCheck("aws.cloudtrail", map[string]bool{"cloud_trails": snap.CloudTrails != nil}, mf)
	}

	return checks, out
}
