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
	MaxFindingsPerCheck = MaxFindings // one check may hold the whole run limit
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
	// ServiceAccounts are the subjects through which a k8s.identity workload
	// would assume its role, for correlate to match against trust policies.
	ServiceAccounts []string `json:"service_accounts,omitempty"`
	// Acceptance is set only by an ExceptionSet; the finding stays in the report.
	Acceptance *Acceptance `json:"acceptance,omitempty"`
}

// Input is what a check supplies.
type Input struct {
	CheckID, CheckVersion       string
	Asset                       Asset
	Key                         string // stable within the check; never a time or rotating address
	State                       State
	Severity, Confidence        string
	Title, Impact, Verification string
	// ImpactLines, if set, is the impact as separate lines, each cleaned by
	// itself so that nothing inside one can start another.
	ImpactLines []string
	Evidence    []Evidence
	Remediation Remediation
	References  []string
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

// stableKey redacts and bounds a key without letting two different keys become
// one: whenever either step changes it, a digest of the original is appended.
func stableKey(raw string) string {
	key := cut(clean(raw), maxShort)
	if key == raw || strings.TrimSpace(key) == "" {
		return key
	}
	sum := sha256.Sum256([]byte(raw))
	suffix := "#" + hex.EncodeToString(sum[:8])
	return cut(key, maxShort-len(suffix)) + suffix
}

// New validates, redacts and identifies a finding.
func New(in Input) (Finding, error) {
	name, ok := canonicalAsset(in.Asset)
	text := func(s string, max int) string { return cut(clean(s), max) }
	f := Finding{
		FingerprintVersion: FingerprintVersion,
		CheckID:            in.CheckID,
		CheckVersion:       text(in.CheckVersion, 32),
		Key:                stableKey(in.Key),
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
	if len(in.ImpactLines) > 0 {
		lines := make([]string, len(in.ImpactLines))
		for i, s := range in.ImpactLines {
			lines[i] = clean(s)
		}
		f.Impact = cut(strings.Join(lines, "\n"), maxText)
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
	Evidence int `json:"evidence"` // items, of findings that may still be listed
	// ByCheck says what the omitted findings were (schema 1.3).
	ByCheck []OmittedCount `json:"by_check,omitempty"`
}

// OmittedCount is how many findings of one severity a check left out.
type OmittedCount struct {
	CheckID  string `json:"check_id"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

func (o *Omitted) count(checkID, severity string, n int) {
	at, found := slices.BinarySearchFunc(o.ByCheck, OmittedCount{CheckID: checkID, Severity: severity},
		func(a, b OmittedCount) int {
			if n := strings.Compare(a.CheckID, b.CheckID); n != 0 {
				return n
			}
			return slices.Index(severities, a.Severity) - slices.Index(severities, b.Severity)
		})
	if !found {
		o.ByCheck = slices.Insert(o.ByCheck, at, OmittedCount{CheckID: checkID, Severity: severity})
	}
	o.ByCheck[at].Count += n
}

// Merge adds other's omitted findings to o.
func (o *Omitted) Merge(other Omitted) {
	o.Findings += other.Findings
	o.Evidence += other.Evidence
	for _, c := range other.ByCheck {
		o.count(c.CheckID, c.Severity, c.Count)
	}
}

// validByCheck reports whether the breakdown stays within the total.
func (o Omitted) validByCheck() bool {
	left := o.Findings
	for _, c := range o.ByCheck {
		if !identifier.MatchString(c.CheckID) || !slices.Contains(severities, c.Severity) || c.Count < 1 || c.Count > left {
			return false
		}
		left -= c.Count
	}
	return true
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
	// Exceptions accepts findings; the zero value accepts nothing.
	Exceptions ExceptionSet

	list     []Finding
	perCheck map[string]int
	seen     map[string]bool
	evidence int
	accepted int
	omitted  Omitted
}

// Add keeps a finding or says why not. An accepted finding keeps no evidence and
// counts toward no limit: the exception set, at most MaxExceptions, bounds them,
// so neither kind can crowd out the other.
func (c *Collector) Add(f Finding) error {
	if err := f.validate(); err != nil {
		return err
	}
	f = c.Exceptions.Accept(f)
	accepted := f.Acceptance != nil
	if accepted {
		f.Evidence = nil
	}
	if c.seen == nil {
		c.seen, c.perCheck = map[string]bool{}, map[string]int{}
	}
	if c.seen[f.Fingerprint] {
		return ErrDuplicate
	}
	check := f.CheckID + "\x00" + f.Asset.Name
	// Over the evidence total a finding is omitted whole, never trimmed, unless
	// its evidence is all from the snapshot: that only repeats the input, so it
	// is left out and the finding kept.
	full := c.evidence+f.evidenceSize() > MaxEvidenceTotal
	onlySnapshot := !slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Type != "snapshot_item" })
	if !accepted && (len(c.list)-c.accepted >= MaxFindings || c.perCheck[check] >= MaxFindingsPerCheck ||
		full && !onlySnapshot) {
		c.omitted.Findings++
		c.omitted.count(f.CheckID, f.Severity, 1)
		return ErrOmitted
	}
	if full {
		c.omitted.Evidence += len(f.Evidence)
		f.Evidence = nil
	}
	c.seen[f.Fingerprint] = true
	if accepted {
		c.accepted++
	} else {
		c.perCheck[check]++
	}
	c.evidence += f.evidenceSize()
	c.list = append(c.list, f)
	return nil
}

// Findings returns what was kept.
func (c *Collector) Findings() []Finding { return slices.Clone(c.list) }

// Omitted returns what was not.
func (c *Collector) Omitted() Omitted {
	o := c.omitted
	o.ByCheck = slices.Clone(o.ByCheck)
	return o
}
