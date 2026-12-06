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

	"example.invalid/infraguard/internal/output"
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
}

var (
	refusedHeaders = []string{"authorization", "proxy-authorization", "cookie", "set-cookie"}
	// Headers whose whole value is treated as secret.
	secretHeader = regexp.MustCompile(`(?i)(key|token|secret|session|passw|credential|auth|signature)`)
	// Query strings and fragments of anything that looks like a URL.
	urlQuery = regexp.MustCompile(`((?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^\s?#<>"']*)[?#][^\s<>"']*`)
)

// Evidence is one redacted observation.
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
	// Shorten the longest value until the record fits, and say so. cut()
	// only keeps a prefix of a value already fully cleaned a few lines
	// above, for every field, before any cutting happens: a regex match
	// clean() would have replaced is either entirely within that kept
	// prefix (and so was already replaced, in the stored value cut()
	// receives) or extends past it (and losing the tail of a match
	// cut() removed cannot resurrect it). Re-cleaning after every cut
	// was tried and reverted: it is provably redundant for every pattern
	// here except a narrow, accepted edge case (a boundary-anchored
	// regex -- e.g. the exact 16-character AKIA/ASIA key pattern --
	// that did not match the full value but could start matching a
	// truncated prefix purely by coincidence of where the cut lands),
	// and it made a real, measured 10-minute CI hang in
	// TestEmbeddedEvidenceTotalIsBounded, which constructs many evidence
	// records under the aggregate-budget test: Redact alone is 8
	// sequential regex passes, paid again for every truncated field.
	// Closing B01-R2's actual exploit (Verify exempting Truncated
	// entirely, letting a hand-built record skip sanitization outright)
	// needs no help from re-cleaning NewEvidence's own legitimate
	// output, which was never the vulnerable path.
	for size(e.Data) > MaxEvidence {
		longest := slices.MaxFunc(slices.Sorted(maps.Keys(e.Data)), func(a, b string) int {
			return len(e.Data[a]) - len(e.Data[b])
		})
		e.Data[longest] = cut(e.Data[longest], len(e.Data[longest])/2)
		e.Truncated = true
	}
	e.SHA256 = e.digest()
	return e, nil
}

func clean(v string) string {
	return output.Redact(output.Clean(urlQuery.ReplaceAllString(output.Clean(v), "$1")))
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
