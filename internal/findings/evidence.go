// Package findings defines results, evidence, findings and the report schema of
// FINDINGS-SCHEMA. It performs no I/O.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/umairmd385/infraguard/internal/output"
)

// Limits of RESOURCE-LIMITS.
const (
	MaxEvidence      = 8 << 10  // encoded data of one observation
	MaxEvidenceTotal = 32 << 20 // per run
)

// ErrEvidence reports evidence that may not be captured.
var ErrEvidence = errors.New("evidence is not allowed")

// Only named fields are captured: no bodies and no cookie values.
var evidenceFields = map[string][]string{
	"dns_record":        {"name", "type", "value", "ttl"},
	"http_header":       {"name", "value", "status", "method", "path"},
	"cookie_attributes": {"name", "secure", "httponly", "samesite", "domain", "path", "expires"},
	"certificate":       {"subject", "issuer", "not_before", "not_after", "dns_names", "serial", "sha256"},
	"tls_result":        {"version", "result"},
	// The fields the infrastructure rules read, spelled as in the snapshot;
	// those of nested objects are flat keys.
	"snapshot_item": {
		"input", "pointer", "value", "count",
		// AWS
		"root_mfa_enabled", "root_access_keys_active", "iam_users", "wildcard_admin",
		"iam_escalation_paths", "principal", "action", "iam_admin_roles",
		"ec2_instances", "id", "imdsv1_enabled", "public_ip",
		"s3_buckets", "name", "public_access_block", "public_policy",
		"security_groups", "default_vpc", "ingress_world", "ports", "port_ranges",
		"protocol", "from", "to", "all_ports", "interfaces", "public_interfaces",
		"cloud_trails", "multi_region", "log_file_validation", "is_logging",
		// Kubernetes
		"namespace", "replicas", "privileged", "host_namespace", "run_as_non_root",
		"host_path_mounts", "automount_sa_token", "writable_rootfs", "exposed_ai_port",
		"service_account_names", "subject", "system_subject", "cluster_admin",
		"wildcard_rules", "grants_secrets", "policy_count", "default_deny_ingress", "default_deny_egress", "pod_security_enforce",
		"powers", "role_arn", "class", "tls", "backends", "listeners", "port", "parents",
		"section_name", "https_redirect", "type", "load_balancer_class",
		"source_ranges", "images",
		// Docker and host
		"unencrypted_tcp", "icc_enabled", "no_new_privileges", "docker_socket_mounted",
		"kptr_restrict", "suid_dumpable", "permit_root_login", "password_authentication",
		// Annotations, only those a rule reads; annotation.alb and
		// annotation.nginx say that some annotation of theirs is present.
		"annotation.alb", "annotation.nginx",
		"annotation.kubernetes.io/ingress.allow-http",
		"annotation.kubernetes.io/ingress.class",
		"annotation.traefik.ingress.kubernetes.io/router.entrypoints",
		"annotation.alb.ingress.kubernetes.io/actions.ssl-redirect",
		"annotation.alb.ingress.kubernetes.io/certificate-arn",
		"annotation.alb.ingress.kubernetes.io/group.name",
		"annotation.alb.ingress.kubernetes.io/listen-ports",
		"annotation.alb.ingress.kubernetes.io/scheme",
		"annotation.alb.ingress.kubernetes.io/ssl-redirect",
		"annotation.nginx.ingress.kubernetes.io/force-ssl-redirect",
		"annotation.nginx.ingress.kubernetes.io/ssl-redirect",
		"annotation.service.beta.kubernetes.io/aws-load-balancer-internal",
		"annotation.service.beta.kubernetes.io/aws-load-balancer-scheme",
		"annotation.service.beta.kubernetes.io/aws-load-balancer-type",
		"annotation.service.beta.kubernetes.io/azure-load-balancer-internal",
		"annotation.service.beta.kubernetes.io/load-balancer-source-ranges",
		"annotation.networking.gke.io/load-balancer-type",
		"annotation.cloud.google.com/load-balancer-type",
	},
}

// requiredIdentifying is the one field, per evidence type, that identifies
// what the observation is about; evidence missing it is not usable even if
// everything else about it checks out.
var requiredIdentifying = map[string]string{
	"dns_record":        "name",
	"http_header":       "name",
	"cookie_attributes": "name",
	"certificate":       "sha256",
	"tls_result":        "version",
	"snapshot_item":     "pointer",
}

var (
	refusedHeaders = []string{"authorization", "proxy-authorization", "cookie", "set-cookie"}
	// Headers whose whole value is treated as secret.
	secretHeader = regexp.MustCompile(`(?i)(key|token|secret|session|passw|credential|auth|signature)`)
	// Query strings and fragments of anything that looks like a URL.
	urlQuery = regexp.MustCompile(`((?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^\s?#<>"']*)[?#][^\s<>"']*`)
)

// Evidence is one redacted observation. A snapshot_item (schema 1.7) is what a
// snapshot says at pointer; it does not show that the provider said it.
type Evidence struct {
	Type       string            `json:"type"`
	Data       map[string]string `json:"data"`
	ObservedAt time.Time         `json:"observed_at"`
	Truncated  bool              `json:"truncated"`
	SHA256     string            `json:"sha256"`
}

// NewEvidence captures allowlisted fields, redacted before they are stored.
func NewEvidence(typ string, data map[string]string, at time.Time) (Evidence, error) {
	allowed, ok := evidenceFields[typ]
	if !ok || len(data) == 0 {
		return Evidence{}, ErrEvidence
	}
	e := Evidence{Type: typ, Data: map[string]string{}, ObservedAt: at.UTC()}
	for k, v := range data {
		if !slices.Contains(allowed, k) {
			return Evidence{}, ErrEvidence
		}
		e.Data[k] = clean(v)
	}
	if typ == "http_header" {
		name := strings.ToLower(strings.TrimSpace(e.Data["name"]))
		if slices.Contains(refusedHeaders, name) {
			return Evidence{}, ErrEvidence
		}
		if secretHeader.MatchString(name) {
			e.Data["value"] = "[REDACTED]"
		}
	}
	if err := e.fit(); err != nil {
		return Evidence{}, err
	}
	e.SHA256 = e.digest()
	// What is returned is exactly what Verify accepts; anything Verify would
	// refuse (a missing identifying field, say) is refused here instead.
	if err := e.Verify(); err != nil {
		return Evidence{}, err
	}
	return e, nil
}

// maxFitRounds bounds fit. Each round that does not finish either halves a
// value or applies a redaction that a cut exposed, and both settle quickly.
const maxFitRounds = 32

// fit shortens the longest values until the record is within MaxEvidence, then
// cleans again. A cut can land inside a redaction marker, or leave a prefix
// that a pattern now matches, so a cut value is not necessarily clean. Cleaning
// runs once per round, after all halving, not after every halving.
func (e *Evidence) fit() error {
	for range maxFitRounds {
		for size(e.Data) > MaxEvidence {
			longest := slices.MaxFunc(slices.Sorted(maps.Keys(e.Data)), func(a, b string) int {
				return len(e.Data[a]) - len(e.Data[b])
			})
			e.Data[longest] = cut(e.Data[longest], len(e.Data[longest])/2)
			e.Truncated = true
		}
		stable := true
		for k, v := range e.Data {
			if c := clean(v); c != v {
				e.Data[k], stable = c, false
			}
		}
		if stable && size(e.Data) <= MaxEvidence {
			return nil
		}
	}
	return ErrEvidence
}

func clean(v string) string {
	s := output.Clean(v)
	if strings.Contains(s, "//") {
		s = output.Clean(urlQuery.ReplaceAllString(s, "$1"))
	}
	return output.Redact(s)
}

func size(data map[string]string) int {
	b, _ := json.Marshal(data) // a map of strings always encodes
	return len(b)
}

// cut shortens s to at most n bytes without splitting a rune.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (e Evidence) digest() string {
	b, _ := json.Marshal(struct {
		Type       string
		Data       map[string]string
		ObservedAt string
		Truncated  bool
	}{e.Type, e.Data, e.ObservedAt.UTC().Format(time.RFC3339Nano), e.Truncated})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Verify checks that the record is within bounds, matches its hash, and still
// obeys the capture contract enforced by NewEvidence: a correct digest proves
// only that Data matches what was hashed, not that Data passed through
// allowlisting and header redaction. A caller holding a mutated Evidence with
// a freshly recomputed SHA256 must still be refused here.
func (e Evidence) Verify() error {
	allowed, ok := evidenceFields[e.Type]
	if !ok || len(e.Data) == 0 || size(e.Data) > MaxEvidence || e.SHA256 != e.digest() {
		return ErrEvidence
	}
	for k, v := range e.Data {
		if !slices.Contains(allowed, k) {
			return ErrEvidence
		}
		// clean is idempotent on content that already passed through it:
		// a value clean() would still change was never actually
		// sanitized, whatever digest was computed over it. This is the
		// same check NewEvidence's own output already satisfies -- for
		// truncated fields too, since NewEvidence re-cleans a value after
		// cutting it -- applied again at the persistence boundary rather
		// than trusted on faith. No exemption for Truncated: that field
		// is caller-writable, and exempting it from this check let a
		// hand-built record with a matching digest skip sanitization
		// entirely by simply claiming to be truncated (M1E-B01-R2).
		if clean(v) != v {
			return ErrEvidence
		}
	}
	// A record missing the field that identifies what it is about is not
	// usable evidence, however it was built: an empty or absent identifying
	// field can still have a correct digest.
	if id, ok := requiredIdentifying[e.Type]; ok && strings.TrimSpace(e.Data[id]) == "" {
		return ErrEvidence
	}
	if e.Type == "http_header" {
		name := strings.ToLower(strings.TrimSpace(e.Data["name"]))
		if slices.Contains(refusedHeaders, name) {
			return ErrEvidence
		}
		// A header name NewEvidence would have redacted must still carry
		// its redaction marker, not the live value: redaction is not
		// optional just because a caller built the record by hand.
		if secretHeader.MatchString(name) && e.Data["value"] != "[REDACTED]" {
			return ErrEvidence
		}
	}
	return nil
}
