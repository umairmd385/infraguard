package findings

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// SchemaVersion is the report schema written by this build.
	SchemaVersion = "1.0"
	// MaxReport is the largest serialized report (RESOURCE-LIMITS).
	MaxReport = 64 << 20
	maxChecks = 30000
)

// ErrReport reports an unreadable or inconsistent report.
var ErrReport = errors.New("invalid report")

var (
	runID         = regexp.MustCompile(`^[0-9a-f]{32}$`)
	modules       = []string{"dns", "email", "tls", "http"}
	notApplicable = []string{"no_mx", "no_https_listener_declared", "asset_kind"}
	sha256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// Closed vocabularies (M1E-H02): the same sets CONFIG and AUTHZ accept,
	// flattened. Which activity/network pairings are mutually valid is a
	// planning-time concern decided before a run starts (CONFIG, AUTHZ) and
	// is not re-derived here.
	activities = []string{"passive", "baseline", "active", "repository"}
	networks   = []string{"public", "private", "provider", "offline"}
	failOns    = []string{"never", "low", "medium", "high", "critical", "info"}
	minConfs   = []string{"low", "medium", "high"}
)

// Check is one planned check and how it ended.
type Check struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	Target    string `json:"target"`
	State     State  `json:"state"`
	Reason    string `json:"reason,omitempty"`
	Mandatory bool   `json:"mandatory"`
}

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

// Report is the published envelope.
type Report struct {
	SchemaVersion string            `json:"schema_version"`
	ToolVersion   string            `json:"tool_version"`
	RunID         string            `json:"run_id"`
	Activity      string            `json:"activity"`
	Network       string            `json:"network"`
	Modules       []string          `json:"modules"`
	NotAssessed   []string          `json:"modules_not_assessed"`
	Digests       map[string]string `json:"digests"`
	Policy        Policy            `json:"policy"`
	Resolver      string            `json:"resolver,omitempty"`
	TrustStore    string            `json:"trust_store,omitempty"`
	Platform      string            `json:"platform,omitempty"`
	Start         time.Time         `json:"start"`
	End           time.Time         `json:"end"`
	Execution     string            `json:"execution"` // complete, incomplete, aborted
	Outcome       string            `json:"outcome"`   // findings, no_findings, undetermined
	Coverage      Coverage          `json:"coverage"`
	Omitted       Omitted           `json:"omitted"`
	Checks        []Check           `json:"checks"`
	Findings      []Finding         `json:"findings"`
	AuditHead     AuditHead         `json:"audit_head"`
}

func conclusive(s State) bool { return s == Pass || s == Fail || s == Warning }

// Validate refuses a report whose summary claims more than its content shows.
// Deciding the summary is the supervisor's work (M1-D).
func (r Report) Validate() error {
	if !runID.MatchString(r.RunID) || r.SchemaVersion != SchemaVersion || r.ToolVersion == "" ||
		!slices.Contains(activities, r.Activity) || !slices.Contains(networks, r.Network) ||
		r.Start.IsZero() || r.End.Before(r.Start) ||
		len(r.Checks) > maxChecks || len(r.Findings) > MaxFindings ||
		r.Omitted.Findings < 0 || r.Omitted.Evidence < 0 ||
		!slices.Contains(failOns, r.Policy.FailOn) || !slices.Contains(minConfs, r.Policy.FailOnMinConfidence) ||
		r.Policy.MinConclusiveRatio < 0 || r.Policy.MinConclusiveRatio > 1 ||
		math.IsNaN(r.Policy.MinConclusiveRatio) {
		return ErrReport
	}
	for k, v := range r.Digests {
		if k == "" || (v != "" && !sha256Hex.MatchString(v)) {
			return ErrReport
		}
	}
	if r.AuditHead.Seq < 0 || (r.AuditHead.Seq > 0 && !sha256Hex.MatchString(r.AuditHead.Hash)) ||
		(r.AuditHead.Seq == 0 && r.AuditHead.Hash != "") {
		return ErrReport
	}
	// Every baseline module is accounted for, assessed or not.
	if len(r.Modules) == 0 || len(r.Modules)+len(r.NotAssessed) != len(modules) {
		return ErrReport
	}
	for _, m := range modules {
		if slices.Contains(r.Modules, m) == slices.Contains(r.NotAssessed, m) {
			return ErrReport
		}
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
		switch c.State {
		case Skipped:
			if strings.TrimSpace(c.Reason) == "" {
				return ErrReport
			}
			broken = true
		case Error:
			broken = true
		case NotApplicable:
			if !slices.Contains(notApplicable, c.Reason) {
				return ErrReport
			}
			continue
		}
		applicable++
		if conclusive(c.State) {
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

	omitted := r.Omitted.Findings+r.Omitted.Evidence > 0
	switch r.Execution {
	case "complete":
		if broken || omitted || len(r.Checks) == 0 {
			return ErrReport
		}
	case "incomplete", "aborted":
	default:
		return ErrReport
	}

	seen, perCheck, evidence := map[string]bool{}, map[string]int{}, 0
	for _, f := range r.Findings {
		state, planned := checks[f.CheckID+"\x00"+f.Asset.Name]
		if f.validate() != nil || seen[f.Fingerprint] || !planned || state != Fail && state != Warning {
			return ErrReport
		}
		seen[f.Fingerprint] = true
		key := f.CheckID + "\x00" + f.Asset.Name
		perCheck[key]++
		evidence += f.evidenceSize()
		if perCheck[key] > MaxFindingsPerCheck || evidence > MaxEvidenceTotal {
			return ErrReport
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

// duplicateKey reports whether any JSON object in data repeats a key at the
// same nesting level. encoding/json silently keeps the last occurrence,
// which would let an attacker-controlled duplicate field disagree with the
// one everything else (including Validate) reasoned about.
func duplicateKey(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() bool // true if a duplicate was found
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				seen := map[string]bool{}
				for dec.More() {
					keyTok, err := dec.Token()
					if err != nil {
						return false
					}
					key, _ := keyTok.(string)
					if seen[key] {
						return true
					}
					seen[key] = true
					if walk() {
						return true
					}
				}
				dec.Token() // consume '}'
			case '[':
				for dec.More() {
					if walk() {
						return true
					}
				}
				dec.Token() // consume ']'
			}
		}
		return false
	}
	return walk()
}

// Decode reads and validates a report. Unknown major versions are refused;
// unknown fields of a newer minor version are ignored.
func Decode(data []byte) (Report, error) {
	var r Report
	if len(data) > MaxReport || duplicateKey(data) || json.Unmarshal(data, &r) != nil {
		return Report{}, ErrReport
	}
	major, _, ok := strings.Cut(r.SchemaVersion, ".")
	if !ok || major != "1" {
		return Report{}, ErrReport
	}
	check := r
	check.SchemaVersion = SchemaVersion
	if err := check.Validate(); err != nil {
		return Report{}, err
	}
	return r, nil
}
