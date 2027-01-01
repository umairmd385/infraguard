package offline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/strictjson"
)

const maxAdvisories = 8 << 20

var ErrDatabase = errors.New("invalid or untrusted offline advisory database")
var safeName = regexp.MustCompile(`^[A-Za-z0-9._/@+:-]{1,256}$`)
var moduleName = regexp.MustCompile(`^[A-Za-z0-9._~/-]{1,256}$`)
var advisoryID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{2,63}$`)
var npmName = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]{0,213}$`)
var cargoName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var licenseID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`)
var stableVersion = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\+[A-Za-z0-9.-]+)?$`)

// Database contains operator-pinned offline advisories.
// Supported canonical ecosystem versions are compared within pinned ranges.
type Database struct {
	Version     string     `json:"version"`
	GeneratedAt time.Time  `json:"generated_at"`
	Source      string     `json:"source"`
	Advisories  []Advisory `json:"advisories"`
	stale       bool
	digest      string
}
type Advisory struct {
	Ecosystem  string   `json:"ecosystem,omitempty"`
	Aliases    []string `json:"aliases,omitempty"`
	ID         string   `json:"id"`
	Package    string   `json:"package"`
	Severity   string   `json:"severity"`
	Introduced string   `json:"introduced,omitempty"`
	Fixed      string   `json:"fixed"`
}

// LoadDatabase verifies the exact bytes against an independently supplied digest.
func LoadDatabase(path, digest string, now time.Time) (*Database, error) {
	f, err := openFile(path)
	if err != nil {
		return nil, ErrDatabase
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxAdvisories {
		return nil, ErrDatabase
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAdvisories+1))
	if err != nil || len(raw) > maxAdvisories {
		return nil, ErrDatabase
	}
	defer clear(raw)
	return ParseDatabase(raw, digest, now)
}

// ParseDatabase verifies a bounded copy against an independently pinned digest.
func ParseDatabase(raw []byte, digest string, now time.Time) (*Database, error) {
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != sha256.Size || len(raw) > maxAdvisories {
		return nil, ErrDatabase
	}
	sum := sha256.Sum256(raw)
	if !bytes.Equal(sum[:], expected) || !uniqueJSON(raw) {
		return nil, ErrDatabase
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var db Database
	if dec.Decode(&db) != nil || dec.Decode(new(any)) != io.EOF || (db.Version != "1" && db.Version != "2") ||
		db.GeneratedAt.IsZero() || db.GeneratedAt.After(now.Add(5*time.Minute)) ||
		!safeName.MatchString(db.Source) || len(db.Advisories) > 50000 {
		return nil, ErrDatabase
	}
	seen := map[string]bool{}
	for i := range db.Advisories {
		a := &db.Advisories[i]
		if db.Version == "1" {
			if a.Ecosystem != "" && a.Ecosystem != "golang" {
				return nil, ErrDatabase
			}
			a.Ecosystem = "golang"
		}
		if !advisoryID.MatchString(a.ID) || len(a.Aliases) > 16 || !validPackage(a.Ecosystem, a.Package) ||
			!slices.Contains([]string{"critical", "high", "medium", "low", "info"}, a.Severity) ||
			!validEcosystemVersion(a.Ecosystem, a.Fixed) || a.Introduced != "" && (!validEcosystemVersion(a.Ecosystem, a.Introduced) || compareEcosystemVersion(a.Ecosystem, a.Introduced, a.Fixed) >= 0) {
			return nil, ErrDatabase
		}
		a.Package = normalizePackage(a.Ecosystem, a.Package)
		for _, id := range append([]string{a.ID}, a.Aliases...) {
			key := a.Ecosystem + "\x00" + a.Package + "\x00" + id
			if !advisoryID.MatchString(id) || seen[key] {
				return nil, ErrDatabase
			}
			seen[key] = true
		}
	}
	db.stale = now.Sub(db.GeneratedAt) > 90*24*time.Hour
	db.digest = hex.EncodeToString(sum[:])
	return &db, nil
}

// Reject duplicate keys and excessive nesting before interpreting a document.
func uniqueJSON(raw []byte) bool { return strictjson.Valid(raw) }

// Comparisons accept only the explicitly supported canonical versions.
// Unsupported ecosystems and spellings remain unknown.
func validPackage(ecosystem, name string) bool {
	if strings.Contains(name, "..") {
		return false
	}
	switch ecosystem {
	case "golang":
		return moduleName.MatchString(name)
	case "npm":
		return npmName.MatchString(name)
	case "cargo":
		return cargoName.MatchString(name)
	case "pypi", "nuget":
		return registryName.MatchString(name)
	default:
		return false
	}
}

func compareVersion(a, b string) int {
	x, y := stableVersion.FindStringSubmatch(a), stableVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0
	}
	for i := 1; i <= 3; i++ {
		if len(x[i]) < len(y[i]) {
			return -1
		}
		if len(x[i]) > len(y[i]) {
			return 1
		}
		if c := strings.Compare(x[i], y[i]); c != 0 {
			return c
		}
	}
	return 0
}

type Component struct {
	Name      string   `json:"name"`
	Version   string   `json:"version,omitempty"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	PURL      string   `json:"purl,omitempty"`
	Licenses  []string `json:"licenses,omitempty"`
}
type Relationship struct {
	From int `json:"from"`
	To   int `json:"to"`
}
type Inventory struct {
	Path                string         `json:"path"`
	Format              string         `json:"format"`
	Components          []Component    `json:"components"`
	Relationships       []Relationship `json:"relationships"`
	AdvisoryStatus      string         `json:"advisory_status"`
	AdvisorySource      string         `json:"advisory_source,omitempty"`
	AdvisoryGeneratedAt string         `json:"advisory_generated_at,omitempty"`
	AdvisorySHA256      string         `json:"advisory_sha256,omitempty"`
}

type cdxComponent struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl"`
	Ref      string `json:"bom-ref"`
	Licenses []struct {
		License struct {
			ID string `json:"id"`
		} `json:"license"`
	} `json:"licenses"`
}
type spdxPackage struct {
	Name     string `json:"name"`
	Version  string `json:"versionInfo"`
	Ref      string `json:"SPDXID"`
	License  string `json:"licenseDeclared"`
	External []struct {
		Type    string `json:"referenceType"`
		Locator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

func component(name, version, purl string) Component {
	c := Component{}
	if safeName.MatchString(name) && output.Redact(name) == name {
		c.Name = name
	}
	if stableVersion.MatchString(version) {
		c.Version = version
	}
	// Accept simple package URLs only. Query and fragment may contain credentials.
	if strings.HasPrefix(purl, "pkg:") && !strings.ContainsAny(purl, "?#") && len(purl) <= 512 {
		base, err := url.PathUnescape(purl)
		if err == nil && safePURL.MatchString(base) {
			kind, rest, ok := strings.Cut(strings.TrimPrefix(base, "pkg:"), "/")
			split := strings.LastIndexByte(rest, '@')
			pkg, v := "", ""
			if split > 0 {
				pkg, v = rest[:split], rest[split+1:]
			}
			if ok && split > 0 && safeName.MatchString(pkg) && validEcosystemVersion(kind, v) && output.Redact(base) == base {
				c.PURL = base
				c.Ecosystem = kind
				if validPackage(kind, pkg) {
					c.Name = normalizePackage(kind, pkg)
					c.Version = v
				} else if kind == "golang" || kind == "npm" || kind == "cargo" || kind == "pypi" || kind == "nuget" {
					return Component{}
				}
			}
		}
	}
	return c
}

func addLicense(c *Component, id string) {
	if licenseID.MatchString(id) && id != "NOASSERTION" && id != "NONE" &&
		output.Redact(id) == id && !slices.Contains(c.Licenses, id) && len(c.Licenses) < 32 {
		c.Licenses = append(c.Licenses, id)
	}
}

func (a *assessor) sbom(path string, raw []byte, db *Database) {
	var header struct {
		Format string `json:"bomFormat"`
		Spec   string `json:"specVersion"`
		SPDX   string `json:"spdxVersion"`
	}
	if json.Unmarshal(raw, &header) != nil {
		if bytes.Contains(raw, []byte(`"bomFormat"`)) || bytes.Contains(raw, []byte(`"spdxVersion"`)) {
			a.Incomplete = true
		}
		return
	}
	if header.Format == "" && header.SPDX == "" {
		return
	}
	if !uniqueJSON(raw) {
		a.Incomplete = true
		return
	}
	inv := Inventory{Path: path, Components: []Component{}, Relationships: []Relationship{}}
	if outputPath := safePath(inv.Path); outputPath != inv.Path {
		inv.Path = outputPath
	}
	refs := map[string]int{}
	edges := [][2]string{}
	switch {
	case header.Format == "CycloneDX" && header.Spec == "1.5" && header.SPDX == "":
		inv.Format = "CycloneDX 1.5"
		var doc struct {
			Components   []cdxComponent `json:"components"`
			Dependencies []struct {
				Ref string   `json:"ref"`
				To  []string `json:"dependsOn"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Components == nil || len(doc.Components) > 10000 {
			a.Incomplete = true
			return
		}
		for _, p := range doc.Components {
			if p.Ref != "" {
				if _, ok := refs[p.Ref]; ok {
					a.Incomplete = true
					return
				}
				refs[p.Ref] = len(inv.Components)
			}
			c := component(p.Name, p.Version, p.PURL)
			for _, l := range p.Licenses {
				addLicense(&c, l.License.ID)
			}
			slices.Sort(c.Licenses)
			inv.Components = append(inv.Components, c)
		}
		for _, d := range doc.Dependencies {
			for _, to := range d.To {
				if len(edges) >= 50000 {
					a.Incomplete = true
					return
				}
				edges = append(edges, [2]string{d.Ref, to})
			}
		}
	case header.SPDX == "SPDX-2.3" && header.Format == "":
		inv.Format = "SPDX 2.3"
		var doc struct {
			Packages      []spdxPackage `json:"packages"`
			Relationships []struct {
				From string `json:"spdxElementId"`
				Type string `json:"relationshipType"`
				To   string `json:"relatedSpdxElement"`
			} `json:"relationships"`
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Packages == nil || len(doc.Packages) > 10000 {
			a.Incomplete = true
			return
		}
		for _, p := range doc.Packages {
			if p.Ref != "" {
				if _, ok := refs[p.Ref]; ok {
					a.Incomplete = true
					return
				}
				refs[p.Ref] = len(inv.Components)
			}
			purl := ""
			for _, e := range p.External {
				if e.Type == "purl" {
					purl = e.Locator
					break
				}
			}
			c := component(p.Name, p.Version, purl)
			addLicense(&c, p.License)
			inv.Components = append(inv.Components, c)
		}
		for _, r := range doc.Relationships {
			if r.Type == "DEPENDS_ON" {
				if len(edges) >= 50000 {
					a.Incomplete = true
					return
				}
				edges = append(edges, [2]string{r.From, r.To})
			}
		}
	default:
		a.Incomplete = true
		return
	}
	if len(a.SBOMs) >= 128 || a.components+len(inv.Components) > 20000 {
		a.Incomplete = true
		return
	}
	a.components += len(inv.Components)
	for _, e := range edges {
		from, ok1 := refs[e[0]]
		to, ok2 := refs[e[1]]
		if !ok1 || !ok2 {
			a.Incomplete = true
			continue
		}
		inv.Relationships = append(inv.Relationships, Relationship{from, to})
	}
	slices.SortFunc(inv.Relationships, func(a, b Relationship) int {
		if a.From != b.From {
			return a.From - b.From
		}
		return a.To - b.To
	})
	inv.AdvisoryStatus = "current"
	if db == nil {
		inv.AdvisoryStatus = "not_provided"
		a.Incomplete = true
	} else {
		inv.AdvisorySource = db.Source
		inv.AdvisoryGeneratedAt = db.GeneratedAt.UTC().Format(time.RFC3339)
		inv.AdvisorySHA256 = db.digest
		if db.stale {
			inv.AdvisoryStatus = "stale"
			a.Incomplete = true
		}
		byPackage := map[string][]Advisory{}
		covered := map[string]bool{}
		for _, adv := range db.Advisories {
			ecosystem := adv.Ecosystem
			if ecosystem == "" && db.Version == "1" {
				ecosystem = "golang"
			}
			key := ecosystem + "\x00" + adv.Package
			covered[ecosystem] = true
			byPackage[key] = append(byPackage[key], adv)
		}
		for _, c := range inv.Components {
			if !covered[c.Ecosystem] || !validPackage(c.Ecosystem, c.Name) || !validEcosystemVersion(c.Ecosystem, c.Version) {
				a.Incomplete = true
				if !db.stale {
					inv.AdvisoryStatus = "partial"
				}
				continue
			}
			for _, adv := range byPackage[c.Ecosystem+"\x00"+c.Name] {
				a.comparisons++
				if a.comparisons > 1000000 {
					a.Incomplete = true
					inv.AdvisoryStatus = "partial"
					break
				}
				if compareEcosystemVersion(c.Ecosystem, c.Version, adv.Fixed) >= 0 || adv.Introduced != "" && compareEcosystemVersion(c.Ecosystem, c.Version, adv.Introduced) < 0 {
					continue
				}
				if len(a.Findings) >= MaxFindings {
					a.Incomplete = true
					continue
				}
				a.Findings = append(a.Findings, Finding{RuleID: "dependency-known-vulnerability", Path: inv.Path, Line: 1, Severity: adv.Severity,
					Title: "Package matches an offline advisory", Remediation: "Review the advisory and upgrade to a fixed version.",
					Advisory: adv.ID, Component: c.Name + "@" + c.Version, FixedVersion: adv.Fixed, Confidence: "version_match"})
			}
		}
	}
	a.SBOMs = append(a.SBOMs, inv)
}

func safePath(path string) string {
	if output.Redact(path) != path || output.Clean(path) != path {
		return "[REDACTED-PATH]"
	}
	return path
}
