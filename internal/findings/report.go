package findings

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/hostname"
)

const (
	// SchemaVersion is the report schema written by this build.
	SchemaVersion = "1.8"
	// quickScanMinor is the first schema minor with quick-scan reports.
	quickScanMinor = "8"
	// MaxReport is the largest serialized report (RESOURCE-LIMITS).
	MaxReport = 64 << 20
	maxChecks = 30000
	// MaxDiscovered caps passive discovery records serialized into a report (RESOURCE-LIMITS).
	MaxDiscovered = 10000
)

// ValidTrustSource reports whether id names a trust bundle a report may
// identify. The set is fixed: nothing can add to it.
func ValidTrustSource(id string) bool {
	switch id {
	case "debian-ca-certificates", "rhel-ca-trust", "suse-ca-bundle":
		return true
	}
	return false
}

// ErrReport reports an unreadable or inconsistent report.
var ErrReport = errors.New("invalid report")

var (
	runID          = regexp.MustCompile(`^[0-9a-f]{32}$`)
	modules        = []string{"dns", "email", "tls", "http"}
	passiveModules = []string{"discovery"}
	activeModules  = []string{"port-scan", "service-detection", "vuln-check", "web-passive"}
	repoModules    = []string{"repo-secrets"}
	cloudModules   = []string{"aws-iam", "aws-s3", "aws-vpc", "aws-cloudtrail"}
	k8sModules     = []string{"k8s-workloads", "k8s-rbac", "k8s-network"}
	hostModules    = []string{"docker-daemon", "host-sysctl", "host-ssh"}
	notApplicable  = []string{"no_mx", "no_https_listener_declared", "asset_kind"} // 1.0 and 1.1
	sha256Hex      = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// Closed vocabularies (M1E-H02): the same sets CONFIG and AUTHZ accept,
	// flattened. Which activity/network pairings are mutually valid is a
	// planning-time concern decided before a run starts (CONFIG, AUTHZ) and
	// is not re-derived here.
	activities = []string{"passive", "baseline", "active", "repository", "cloud", "kubernetes", "host"}
	networks   = []string{"public", "private", "provider", "offline", "cluster", "local"}
	failOns    = []string{"never", "low", "medium", "high", "critical", "info"}
	minConfs   = []string{"low", "medium", "high"}
)

// Observation is one member of a check's expected scope and what became of it.
type Observation struct {
	ID     string `json:"id"`
	Status string `json:"status"` // observed, incomplete or untested
	Reason string `json:"reason,omitempty"`
}

// Observation statuses and completeness (docs/design/RESULT-CONTRACT.md).
const (
	Reported     = "reported" // the check's word only
	Sampled      = "sampled"
	Unverified   = "unverified"
	AllEndpoints = "all"
	Observed     = "observed"
	Incomplete   = "incomplete"
	Untested     = "untested"
	Complete     = "complete"
	Partial      = "partial"
)

// Check is one planned check and how it ended.
type Check struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	Target    string `json:"target"`
	State     State  `json:"state"`
	Reason    string `json:"reason,omitempty"`
	Mandatory bool   `json:"mandatory"`

	// Whether the approved procedure completed; empty where no check ran to a
	// verdict. Untested members mean not every endpoint was covered.
	Completeness string        `json:"completeness,omitempty"`
	Sampling     string        `json:"sampling,omitempty"`
	Observations []Observation `json:"observations,omitempty"`
	// What can be said about endpoints beyond those observed. A report never
	// claims that all of them were covered.
	EndpointCoverage string `json:"endpoint_coverage,omitempty"`
	// Regions are the cloud regions a region-scoped check read (1.5).
	Regions []string `json:"regions,omitempty"`
	// RegionsExcluded are enabled regions the operator left out (1.6).
	RegionsExcluded []string `json:"regions_excluded,omitempty"`
	// RoleTrust is what aws.iam read of the trust policies of administrator and
	// escalating roles (1.5).
	RoleTrust []RoleTrust `json:"role_trust,omitempty"`
}

// RoleTrust names the sub claim patterns a role's trust policy allows.
// Unevaluated means it may allow more than Subjects says.
type RoleTrust struct {
	Role        string   `json:"role"`
	Subjects    []string `json:"subjects,omitempty"`
	Unevaluated bool     `json:"unevaluated,omitempty"`
}

// RegionScoped reports whether a check's findings depend on which regions were
// read.
func RegionScoped(id string) bool { return id == "aws.vpc" || id == "aws.cloudtrail" }

// Coverage is the conclusive share of applicable checks (ADR-0008).
type Coverage struct {
	Status     string  `json:"status"` // sufficient or insufficient
	Conclusive int     `json:"conclusive"`
	Applicable int     `json:"applicable"`
	Ratio      float64 `json:"ratio"`
}

// Policy is the CI policy that was in force.
type Policy struct {
	FailOn              string  `json:"fail_on"`
	FailOnMinConfidence string  `json:"fail_on_min_confidence"`
	MinConclusiveRatio  float64 `json:"min_conclusive_ratio"`
}

// AuditHead ties a report to the audit ledger as it stood at publication.
type AuditHead struct {
	Seq  int    `json:"seq"`
	Hash string `json:"hash"`
}

// DiscoveredAsset records a domain/subdomain observed passively (M3, F07, S14).
// Discovered assets are inventory only and never become execution targets automatically.
type DiscoveredAsset struct {
	Name         string    `json:"name"`
	ParentDomain string    `json:"parent_domain"`
	Source       string    `json:"source"`
	Status       string    `json:"status"` // discovered
	FirstSeen    time.Time `json:"first_seen"`
}

// Report is the published envelope.
type Report struct {
	SchemaVersion string `json:"schema_version"`
	// QuickScan marks a report of "scan" (1.8): nobody approved it and no
	// ledger records it, so it has no grant, trust store or audit head.
	QuickScan        bool              `json:"quick_scan,omitempty"`
	ToolVersion      string            `json:"tool_version"`
	RunID            string            `json:"run_id"`
	Activity         string            `json:"activity"`
	Network          string            `json:"network"`
	Modules          []string          `json:"modules"`
	NotAssessed      []string          `json:"modules_not_assessed"`
	Digests          map[string]string `json:"digests"`
	Policy           Policy            `json:"policy"`
	Resolver         string            `json:"resolver,omitempty"`
	TrustStore       string            `json:"trust_store,omitempty"`
	TrustStoreSHA256 string            `json:"trust_store_sha256,omitempty"`
	Platform         string            `json:"platform,omitempty"`
	Start            time.Time         `json:"start"`
	End              time.Time         `json:"end"`
	Execution        string            `json:"execution"` // complete, incomplete, aborted
	Outcome          string            `json:"outcome"`   // findings, no_findings, undetermined
	Coverage         Coverage          `json:"coverage"`
	Omitted          Omitted           `json:"omitted"`
	Checks           []Check           `json:"checks"`
	Findings         []Finding         `json:"findings"`
	Discovered       []DiscoveredAsset `json:"discovered,omitempty"`
	AuditHead        AuditHead         `json:"audit_head"`
}

func conclusive(s State) bool { return s == Pass || s == Fail || s == Warning }

// Validate refuses a report whose summary claims more than its content shows.
// Deciding the summary is the supervisor's work (M1-D).
func (r Report) Validate() error {
	if r.SchemaVersion != SchemaVersion {
		return ErrReport
	}
	if r.QuickScan {
		if !r.validQuickScan() {
			return ErrReport
		}
	} else if !ValidTrustSource(r.TrustStore) || !sha256Hex.MatchString(r.TrustStoreSHA256) {
		return ErrReport
	}
	return r.consistent(true)
}

// quickScanNetworks are the activities a quick scan has, each with its network.
var quickScanNetworks = map[string]string{"kubernetes": "cluster", "cloud": "provider", "host": "local"}

// validQuickScan reports whether r claims nothing a quick scan does not have.
// The only input it can name is the snapshot.
func (r Report) validQuickScan() bool {
	network, ok := quickScanNetworks[r.Activity]
	_, snapshot := r.Digests["snapshot"]
	return ok && r.Network == network && snapshot && len(r.Digests) == 1 &&
		r.TrustStore == "" && r.TrustStoreSHA256 == "" && r.Resolver == "" && r.AuditHead == (AuditHead{})
}

// consistent is what every version of the schema requires.
// observed says whether the report carries observation metadata (1.2).
func (r Report) consistent(observed bool) error {
	if !runID.MatchString(r.RunID) || r.ToolVersion == "" ||
		!slices.Contains(activities, r.Activity) || !slices.Contains(networks, r.Network) ||
		r.Start.IsZero() || r.End.Before(r.Start) ||
		len(r.Checks) > maxChecks || len(r.Findings) > MaxFindings+MaxExceptions ||
		r.Omitted.Findings < 0 || r.Omitted.Evidence < 0 || !r.Omitted.validByCheck() ||
		!slices.Contains(failOns, r.Policy.FailOn) || !slices.Contains(minConfs, r.Policy.FailOnMinConfidence) ||
		r.Policy.MinConclusiveRatio < 0 || r.Policy.MinConclusiveRatio > 1 ||
		math.IsNaN(r.Policy.MinConclusiveRatio) {
		return ErrReport
	}
	for k, v := range r.Digests {
		if k == "" || !sha256Hex.MatchString(v) {
			return ErrReport
		}
	}
	// The configuration digest is required of every run (FINDINGS-SCHEMA: the
	// report envelope carries "config, grant and document digests"); every
	// run has a config, so authz.Snapshot.Digests always includes it. The
	// grant digest is conditional (only private/grant-bearing runs apply
	// one; see authz.applyGrant) and which document digests a specific
	// authorized run requires is plan-dependent — both are left to M1-D,
	// which has visibility into the run's authorized type and plan. A quick
	// scan has no configuration (validQuickScan).
	if _, ok := r.Digests["config"]; !ok && !r.QuickScan {
		return ErrReport
	}
	if r.AuditHead.Seq < 0 || (r.AuditHead.Seq > 0 && !sha256Hex.MatchString(r.AuditHead.Hash)) ||
		(r.AuditHead.Seq == 0 && r.AuditHead.Hash != "") {
		return ErrReport
	}
	// Every module for the run's activity is accounted for, assessed or not.
	expectedMods := modules
	switch r.Activity {
	case "passive":
		expectedMods = passiveModules
	case "active":
		expectedMods = activeModules
	case "repository":
		expectedMods = repoModules
	case "cloud":
		expectedMods = cloudModules
	case "kubernetes":
		expectedMods = k8sModules
	case "host":
		expectedMods = hostModules
	}
	if len(r.Modules) == 0 || len(r.Modules)+len(r.NotAssessed) != len(expectedMods) {
		return ErrReport
	}
	for _, m := range expectedMods {
		if slices.Contains(r.Modules, m) == slices.Contains(r.NotAssessed, m) {
			return ErrReport
		}
	}
	if len(r.Discovered) > MaxDiscovered {
		return ErrReport
	}
	seenDiscovered := map[string]bool{}
	for _, d := range r.Discovered {
		canonName, errN := hostname.Canonical(d.Name)
		canonParent, errP := hostname.Canonical(d.ParentDomain)
		if errN != nil || errP != nil || canonName != d.Name || canonParent != d.ParentDomain ||
			strings.TrimSpace(d.Source) == "" || len(d.Source) > maxShort ||
			d.Status != "discovered" || d.FirstSeen.IsZero() {
			return ErrReport
		}
		dk := d.Name + "\x00" + d.ParentDomain + "\x00" + d.Source
		if seenDiscovered[dk] {
			return ErrReport
		}
		seenDiscovered[dk] = true
	}

	checks := map[string]State{}
	var concluded, applicable int
	var broken, mandatoryOpen bool
	for _, c := range r.Checks {
		key := c.ID + "\x00" + c.Target
		if _, dup := checks[key]; dup || c.ID == "" || c.Target == "" || !slices.Contains(states, c.State) {
			return ErrReport
		}
		checks[key] = c.State
		if observed && !c.ValidObservations() ||
			!observed && (c.Completeness != "" || c.Sampling != "" || c.EndpointCoverage != "" || len(c.Observations) > 0) {
			return ErrReport
		}
		switch c.State {
		case Skipped:
			if strings.TrimSpace(c.Reason) == "" {
				return ErrReport
			}
			broken = true
		case Error:
			broken = true
		case NotApplicable:
			if observed && !NotApplicableFor(c.ID, c.Reason) || !observed && !slices.Contains(notApplicable, c.Reason) {
				return ErrReport
			}
			continue
		}
		// ADR-0008 (P9-R1): a procedure that did not complete is incomplete
		// execution, whatever the ratio says.
		broken = broken || observed && c.Completeness == Partial
		applicable++
		if conclusive(c.State) && (!observed || c.Completeness == Complete) {
			concluded++
		} else if c.Mandatory {
			mandatoryOpen = true
		}
	}

	ratio := 0.0
	if applicable > 0 {
		ratio = float64(concluded) / float64(applicable)
	}
	if r.Coverage.Conclusive != concluded || r.Coverage.Applicable != applicable ||
		math.Abs(r.Coverage.Ratio-ratio) > 1e-9 {
		return ErrReport
	}
	enough := applicable > 0 && ratio >= r.Policy.MinConclusiveRatio && !mandatoryOpen
	switch r.Coverage.Status {
	case "sufficient":
		if !enough {
			return ErrReport
		}
	case "insufficient":
	default:
		return ErrReport
	}

	omitted := r.Omitted.Findings > 0 || r.Omitted.Evidence > 0 // a sum could overflow
	switch r.Execution {
	case "complete":
		if broken || omitted || len(r.Checks) == 0 {
			return ErrReport
		}
	case "incomplete", "aborted":
	default:
		return ErrReport
	}

	// Accepted and unaccepted findings have separate limits.
	seen, perCheck, evidence := map[string]bool{}, map[string]int{}, 0
	confirmed, accepted := map[string]bool{}, 0
	for _, f := range r.Findings {
		state, planned := checks[f.CheckID+"\x00"+f.Asset.Name]
		if f.validate() != nil || seen[f.Fingerprint] || !planned || state != Fail && state != Warning {
			return ErrReport
		}
		seen[f.Fingerprint] = true
		key := f.CheckID + "\x00" + f.Asset.Name
		confirmed[key] = true
		if a := f.Acceptance; a == nil {
			perCheck[key]++
		} else {
			accepted++
			_, err := time.Parse(time.RFC3339, a.NotAfter)
			if _, ok := r.Digests["exceptions"]; !ok || err != nil || !exceptionID.MatchString(a.ExceptionID) {
				return ErrReport
			}
		}
		evidence += f.evidenceSize()
		if perCheck[key] > MaxFindingsPerCheck || evidence > MaxEvidenceTotal {
			return ErrReport
		}
	}
	if accepted > MaxExceptions || len(r.Findings)-accepted > MaxFindings {
		return ErrReport
	}

	// A confirmed state rests on a finding, unless findings had to be left out.
	if observed && r.Omitted.Findings == 0 {
		for _, c := range r.Checks {
			if (c.State == Fail || c.State == Warning) && !confirmed[c.ID+"\x00"+c.Target] {
				return ErrReport
			}
		}
	}

	switch r.Outcome {
	case "findings":
		if len(r.Findings) == 0 && r.Omitted.Findings == 0 {
			return ErrReport
		}
	case "no_findings":
		if len(r.Findings) > 0 || omitted || r.Execution != "complete" || r.Coverage.Status != "sufficient" {
			return ErrReport
		}
	case "undetermined":
		if len(r.Findings) > 0 || r.Omitted.Findings > 0 {
			return ErrReport
		}
	default:
		return ErrReport
	}
	return nil
}

// knownField returns the JSON name and type of the field that encoding/json
// would decode key into: the exact name, else one equal under Unicode case
// folding.
func knownField(rt reflect.Type, key string) (string, reflect.Type, bool) {
	var name string
	var typ reflect.Type
	for i := range rt.NumField() {
		f := rt.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || tag == "-" {
			continue
		}
		if tag == "" {
			tag = f.Name
		}
		if tag == key {
			return tag, f.Type, true
		}
		if typ == nil && strings.EqualFold(tag, key) {
			name, typ = tag, f.Type
		}
	}
	return name, typ, typ != nil
}

// duplicateOrAliasedKey reports whether any JSON object in data repeats a
// key, or, where rt says the object decodes into a known struct, uses two
// keys that are the same field under encoding/json's case-folding
// fallback matching (e.g. "execution" and "Execution"): encoding/json
// resolves both to one Go field with "last one wins," which would let an
// attacker-controlled alias disagree with the field everything else
// (including Validate) reasoned about. Free-form map keys (Digests, an
// Evidence's Data) are intentionally checked for exact duplicates only:
// they are not struct fields and folding their case would change what they
// mean, which the schema never asked for.
// maxWalkDepth bounds duplicateOrAliasedKey's recursion itself (stack
// safety); maxWalkTokens bounds its total work regardless of shape (time
// safety). Both limits exist because a fuzzer found that recursion depth
// alone is not enough: even bailing out of recursion still has to consume
// the rest of an adversarial value, which for a sufficiently large
// flat-but-deep input is itself slow enough to look hung. Once either
// budget is spent, walkAbort unwinds every pending frame immediately via
// panic/recover, local to this one function, rather than trying to finish
// consuming a value whose size was itself the attack.
//
// An abort does not mean "no duplicate found": it means validation did not
// finish, and Decode (M1E-B02-R2) must fail closed on that, the same as on
// an actual duplicate -- json.Unmarshal's own silent "last write wins" on a
// duplicate key or map entry is not a substitute for this check, so letting
// an abort fall through to Unmarshal would accept exactly what this
// function exists to catch.
//
// maxWalkTokens must therefore comfortably cover the documented largest
// legitimate report, not just a "typical" one, or that report would always
// abort and always be rejected. The qualification suite's resource-limit
// test publishes and inspects a real report with maxChecks (30,000) checks
// and 2,000 findings, serializing to roughly 15.8 MB; at a conservative
// ceiling of 32 tokens per check or finding (each has only a handful of
// scalar fields, so this already has a wide margin), that is under
// 1,100,000 tokens. maxWalkTokens is set well above that, with headroom for
// nested evidence, while a single flat token-counting pass over even
// several million tokens remains a fast, linear, non-recursive scan (the
// kind of input the original fix's "much faster, non-recursive at this
// scale" json.Unmarshal reasoning actually describes) -- not the recursive
// hang the depth cap exists to prevent.
const (
	maxWalkDepth  = 64
	maxWalkTokens = 4000000
)

type walkAbort struct{}

// duplicateOrAliasedKey reports whether data contains a duplicate or
// case-aliased key, and whether that could be established at all: an
// aborted walk (depth or token budget exhausted, or a token error) always returns
// incomplete=true, regardless of dup, and must be treated as a validation
// failure, not as "no duplicate" (M1E-B02-R2).
func duplicateOrAliasedKey(data []byte, rt reflect.Type) (dup bool, incomplete bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(walkAbort); !ok {
				panic(r)
			}
			dup, incomplete = false, true
		}
	}()
	dec := json.NewDecoder(bytes.NewReader(data))
	tokens := 0
	next := func() json.Token {
		tokens++
		if tokens > maxWalkTokens {
			panic(walkAbort{})
		}
		tok, err := dec.Token()
		if err != nil {
			panic(walkAbort{})
		}
		return tok
	}
	var walk func(reflect.Type, int) bool
	walk = func(rt reflect.Type, depth int) bool {
		if depth > maxWalkDepth {
			panic(walkAbort{})
		}
		delim, ok := next().(json.Delim)
		if !ok {
			return false // scalar: nothing to check or recurse into
		}
		for rt != nil && (rt.Kind() == reflect.Ptr || rt.Kind() == reflect.Interface) {
			rt = rt.Elem()
		}
		switch delim {
		case '{':
			isStruct := rt != nil && rt.Kind() == reflect.Struct
			var mapElem reflect.Type
			if rt != nil && rt.Kind() == reflect.Map {
				mapElem = rt.Elem()
			}
			seen := map[string]bool{}
			for dec.More() {
				key, _ := next().(string) // already unescaped
				dupKey, childType := key, mapElem
				if isStruct {
					childType = nil // an unknown newer-minor field: skip deep check
					if name, typ, ok := knownField(rt, key); ok {
						dupKey, childType = name, typ // alias collision, not just exact
					}
				}
				if seen[dupKey] {
					return true
				}
				seen[dupKey] = true
				if walk(childType, depth+1) {
					return true
				}
			}
			next() // consume '}'
		case '[':
			var elem reflect.Type
			if rt != nil && (rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array) {
				elem = rt.Elem()
			}
			for dec.More() {
				if walk(elem, depth+1) {
					return true
				}
			}
			next() // consume ']'
		}
		return false
	}
	return walk(rt, 0), false
}

// Decode reads and validates a report. Unknown major versions are refused;
// unknown fields of a newer minor version are ignored.
func Decode(data []byte) (Report, error) {
	if len(data) > MaxReport {
		return Report{}, ErrReport // before any work proportional to its size
	}
	var r Report
	dup, incomplete := duplicateOrAliasedKey(data, reflect.TypeOf(r))
	// incomplete means the duplicate-key scan itself could not finish within
	// its depth/token budget or hit a token error, not that it found nothing: accepting that as
	// "no duplicate" would let exactly the adversarial shape the budget
	// exists to bound through unvalidated, via json.Unmarshal's own silent
	// last-write-wins handling of a duplicate key or map entry (M1E-B02-R2).
	if dup || incomplete || json.Unmarshal(data, &r) != nil {
		return Report{}, ErrReport
	}
	if err := r.ValidateReadable(); err != nil {
		return Report{}, err
	}
	return r, nil
}

// ValidateReadable checks that r satisfies invariants for any readable v1
// minor version (1.0, 1.1, or 1.2+), preserving version-specific trust rules.
func (r Report) ValidateReadable() error {
	major, minor, ok := strings.Cut(r.SchemaVersion, ".")
	if !ok || major != "1" || !isASCIIDigits(minor) {
		return ErrReport
	}
	// Checked here, before an older minor is validated as the current one.
	if n := strings.TrimLeft(minor, "0"); r.QuickScan && len(n) < 2 && n < quickScanMinor {
		return ErrReport
	}
	switch minor {
	case "0":
		// 1.0 identified no trust snapshot and is not read as if it had.
		if r.TrustStore != "" && r.TrustStore != "system" || r.TrustStoreSHA256 != "" {
			return ErrReport
		}
		return r.consistent(false)
	case "1":
		// 1.1 recorded no observations and is given none.
		if !ValidTrustSource(r.TrustStore) || !sha256Hex.MatchString(r.TrustStoreSHA256) {
			return ErrReport
		}
		return r.consistent(false)
	default:
		check := r
		check.SchemaVersion = SchemaVersion
		return check.Validate()
	}
}

// isASCIIDigits reports whether s is a non-empty string of ASCII decimal digits.
func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// NotApplicableReason reports whether code is on the closed list of reasons a
// check may be NOT_APPLICABLE (ADR-0008).
func NotApplicableReason(code string) bool {
	_, listed := applicability[code]
	return listed
}
