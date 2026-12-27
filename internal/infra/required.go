package infra

import (
	"encoding/json"
	"strings"
)

// Fields the shipped collectors always write, per snapshot section. A missing
// one decodes to a zero value that reads as secure, so the section it is in
// proves nothing. Dotted names are fields of nested objects.
var (
	awsRequired = map[string]string{
		"iam_users":            "name wildcard_admin",
		"iam_escalation_paths": "principal action",
		"ec2_instances":        "id imdsv1_enabled public_ip",
		"s3_buckets":           "name public_access_block public_policy",
		"security_groups":      "id default_vpc ingress_world all_ports ports port_ranges",
		"cloud_trails":         "name multi_region log_file_validation is_logging",
	}
	k8sRequired = map[string]string{
		"workloads": "namespace name privileged host_namespace run_as_non_root host_path_mounts " +
			"automount_sa_token writable_rootfs exposed_ai_port service_account_names",
		"rbac_bindings":    "name subject system_subject cluster_admin wildcard_rules grants_secrets",
		"network_policies": "namespace policy_count default_deny_ingress default_deny_egress",
		"namespaces":       "name pod_security_enforce",
		"service_accounts": "namespace name role_arn",
		"services":         "namespace name type load_balancer_class source_ranges annotations images ports",
		"ingresses":        "namespace name class tls annotations backends",
		"gateways":         "namespace name class annotations listeners listeners.name listeners.protocol listeners.port",
		"http_routes":      "namespace name parents parents.name https_redirect backends backends.namespace backends.name",
	}
	hostRequired = map[string]string{
		"docker_daemon": "unencrypted_tcp icc_enabled no_new_privileges",
		"containers":    "name privileged docker_socket_mounted",
		"sysctl":        "kptr_restrict suid_dumpable",
		"ssh":           "permit_root_login password_authentication",
	}
)

// unprovenSections names the sections of raw in which a required field is
// missing or null. raw has already been decoded strictly.
func unprovenSections(raw []byte, required map[string]string) map[string]bool {
	var doc map[string]any
	out := map[string]bool{}
	if json.Unmarshal(raw, &doc) != nil {
		return out // the strict decoder accepted only an object or null
	}
	for section, fields := range required {
		if doc[section] == nil {
			continue // an absent section is judged by the check that reads it
		}
		for _, field := range strings.Fields(fields) {
			if lacks(doc[section], strings.Split(field, ".")) {
				out[section] = true
			}
		}
	}
	return out
}

func lacks(v any, path []string) bool {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			if lacks(item, path) {
				return true
			}
		}
		return false
	case map[string]any:
		return v[path[0]] == nil || len(path) > 1 && lacks(v[path[0]], path[1:])
	}
	return true
}

// without drops from present the sections that are unproven.
func without(present, unproven map[string]bool) map[string]bool {
	for section := range present {
		if unproven[section] {
			present[section] = false
		}
	}
	return present
}
