package findings

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/hostname"
)

// State is the result of one check.
type State string

// Check states.
const (
	Pass          State = "PASS"
	Fail          State = "FAIL"
	Warning       State = "WARNING"
	Unknown       State = "UNKNOWN"
	Error         State = "ERROR"
	Skipped       State = "SKIPPED"
	NotApplicable State = "NOT_APPLICABLE"
)

var states = []State{Pass, Fail, Warning, Unknown, Error, Skipped, NotApplicable}

// FingerprintVersion identifies the encoding below.
const FingerprintVersion = "ig-fp-1"

// Limits of RESOURCE-LIMITS.
const (
	MaxFindingsPerCheck = 20
	MaxFindings         = 2000
	maxShort            = 256
	maxText             = 4 << 10
	maxEvidencePer      = 8
)

// Errors for findings and the collector.
var (
	ErrFinding   = errors.New("invalid finding")
	ErrOmitted   = errors.New("finding limit reached; the finding is counted as omitted")
	ErrDuplicate = errors.New("duplicate finding")
)

var (
	severities  = []string{"critical", "high", "medium", "low", "info"}
	confidences = []string{"high", "medium", "low"}
	identifier  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,255}$`)
)

// Asset is what a finding is about.
type Asset struct {
	Kind        string   `json:"kind"` // domain or cidr
	Name        string   `json:"name"`
	ResolvedIPs []string `json:"resolved_ips,omitempty"`
}

// Remediation is advice; platform items are conditional unless observed.
type Remediation struct {
	General          string   `json:"general"`
	PlatformSpecific []string `json:"platform_specific,omitempty"`
}

// Finding is a validated FAIL or WARNING.
type Finding struct {
	ID                 string      `json:"finding_id"`
	Fingerprint        string      `json:"fingerprint"`
	FingerprintVersion string      `json:"fingerprint_version"`
	CheckID            string      `json:"check_id"`
	CheckVersion       string      `json:"check_version"`
	Key                string      `json:"stable_key"`
	Asset              Asset       `json:"asset"`
	State              State       `json:"state"`
	Severity           string      `json:"severity"`
	Confidence         string      `json:"confidence"`
	Title              string      `json:"title"`
	Impact             string      `json:"impact"`
	Evidence           []Evidence  `json:"evidence,omitempty"`
	Remediation        Remediation `json:"remediation"`
	Verification       string      `json:"verification"`
	References         []string    `json:"references,omitempty"`
}

// Input is what a check supplies.
type Input struct {
	CheckID, CheckVersion       string
	Asset                       Asset
	Key                         string // stable within the check; never a time or rotating address
	State                       State
	Severity, Confidence        string
	Title, Impact, Verification string
	Evidence                    []Evidence
	Remediation                 Remediation
	References                  []string
}

// Fingerprint is SHA-256 over length-prefixed fields (FINDINGS-SCHEMA).
func Fingerprint(checkID, assetKind, assetName, key string) string {
	h := sha256.New()
	for _, field := range []string{FingerprintVersion, checkID, assetKind, assetName, key} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(field)))
		h.Write(n[:])
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}

var (
	awsAccountAsset = regexp.MustCompile(`^[0-9]{12}$`)
	k8sClusterAsset = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	hostAssetName   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,253}$`)
)

func canonicalAsset(a Asset) (string, bool) {
	switch a.Kind {
	case "domain":
		name, err := hostname.Canonical(a.Name)
		return name, err == nil
	case "cidr":
		p, err := netip.ParsePrefix(a.Name)
		return p.String(), err == nil && p == p.Masked()
	case "repository":
		return a.Name, a.Name != "" && len(a.Name) <= maxText && !strings.ContainsAny(a.Name, "\x00\r\n")
	case "aws_account":
		return a.Name, awsAccountAsset.MatchString(a.Name)
	case "k8s_cluster":
		return a.Name, k8sClusterAsset.MatchString(a.Name)
	case "host":
		return a.Name, hostAssetName.MatchString(a.Name)
	}
	return "", false
}

// New validates, redacts and identifies a finding.
func New(in Input) (Finding, error) {
	name, ok := canonicalAsset(in.Asset)
	text := func(s string, max int) string { return cut(clean(s), max) }
	f := Finding{
		FingerprintVersion: FingerprintVersion,
		CheckID:            in.CheckID,
		CheckVersion:       text(in.CheckVersion, 32),
		Key:                text(in.Key, maxShort),
		Asset:              Asset{Kind: in.Asset.Kind, Name: name, ResolvedIPs: slices.Clone(in.Asset.ResolvedIPs)},
		State:              in.State,
		Severity:           in.Severity,
		Confidence:         in.Confidence,
		Title:              text(in.Title, maxShort),
		Impact:             text(in.Impact, maxText),
		Verification:       text(in.Verification, maxText),
		Remediation:        Remediation{General: text(in.Remediation.General, maxText)},
		Evidence:           slices.Clone(in.Evidence),
	}
	for _, s := range in.Remediation.PlatformSpecific {
		f.Remediation.PlatformSpecific = append(f.Remediation.PlatformSpecific, text(s, maxText))
	}
	for _, s := range in.References {
		f.References = append(f.References, text(s, maxShort))
	}
	if !ok || len(in.Remediation.PlatformSpecific) > 8 || len(in.References) > 8 {
		return Finding{}, ErrFinding
	}
	f.Fingerprint = Fingerprint(f.CheckID, f.Asset.Kind, f.Asset.Name, f.Key)
	f.ID = "F-" + f.Fingerprint[:16]
	if err := f.validate(); err != nil {
		return Finding{}, err
	}
	return f, nil
}

func (f Finding) validate() error {
	name, ok := canonicalAsset(f.Asset)
	switch {
	case !ok || name != f.Asset.Name,
		!identifier.MatchString(f.CheckID),
		f.State != Fail && f.State != Warning,
		!slices.Contains(severities, f.Severity),
		!slices.Contains(confidences, f.Confidence),
		strings.TrimSpace(f.Key) == "" || strings.TrimSpace(f.Title) == "",
		strings.TrimSpace(f.Remediation.General) == "",
		f.CheckVersion == "",
		f.FingerprintVersion != FingerprintVersion,
		f.Fingerprint != Fingerprint(f.CheckID, f.Asset.Kind, f.Asset.Name, f.Key),
		f.ID != "F-"+f.Fingerprint[:16],
		len(f.Evidence) > maxEvidencePer || len(f.Asset.ResolvedIPs) > 100:
		return ErrFinding
	}
	for _, ip := range f.Asset.ResolvedIPs {
		if _, err := netip.ParseAddr(ip); err != nil {
			return ErrFinding
		}
	}
	for _, e := range f.Evidence {
		if e.Verify() != nil {
			return ErrFinding
		}
	}
	return nil
}

// Omitted counts what limits kept out of a report.
type Omitted struct {
	Findings int `json:"findings"`
	Evidence int `json:"evidence"`
}

// evidenceSize is the encoded size of a finding's evidence data.
func (f Finding) evidenceSize() int {
	n := 0
	for _, e := range f.Evidence {
		n += size(e.Data)
	}
	return n
}

// EvidenceSize is the encoded size of a finding's embedded evidence data, so
// that a report's aggregate evidence budget (standalone files plus embedded
// evidence; RESOURCE-LIMITS) can be accounted for from outside this package.
func (f Finding) EvidenceSize() int { return f.evidenceSize() }

// Collector gathers findings within the limits and counts the rest.
type Collector struct {
	list     []Finding
	perCheck map[string]int
	seen     map[string]bool
	evidence int
	omitted  Omitted
}

// Add keeps a finding or says why not.
func (c *Collector) Add(f Finding) error {
	if err := f.validate(); err != nil {
		return err
	}
	if c.seen == nil {
		c.seen, c.perCheck = map[string]bool{}, map[string]int{}
	}
	if c.seen[f.Fingerprint] {
		return ErrDuplicate
	}
	check := f.CheckID + "\x00" + f.Asset.Name
	// A finding over the evidence total is omitted whole, never trimmed.
	if len(c.list) >= MaxFindings || c.perCheck[check] >= MaxFindingsPerCheck ||
		c.evidence+f.evidenceSize() > MaxEvidenceTotal {
		c.omitted.Findings++
		return ErrOmitted
	}
	c.seen[f.Fingerprint] = true
	c.perCheck[check]++
	c.evidence += f.evidenceSize()
	c.list = append(c.list, f)
	return nil
}

// Findings returns what was kept.
func (c *Collector) Findings() []Finding { return slices.Clone(c.list) }

// Omitted returns what was not.
func (c *Collector) Omitted() Omitted { return c.omitted }
