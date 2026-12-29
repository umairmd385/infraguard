// Package supplychain implements M10 software bill of materials (CycloneDX
// 1.5), license policy verification, Ed25519 artifact signing, and tamper-
// evident external audit-ledger anchoring using only the Go standard library.
package supplychain

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

//go:embed license_policy.json
var licensePolicyRaw []byte

// ErrLicenseViolation reports an unapproved or unknown dependency license.
var ErrLicenseViolation = errors.New("dependency license policy violation")

// LicensePolicy defines allowlisted SPDX expressions and vetted modules.
type LicensePolicy struct {
	AllowedLicenses []string          `json:"allowed_licenses"`
	ModuleLicenses  map[string]string `json:"module_licenses"`
}

// DefaultLicensePolicy returns the embedded M10 dependency license policy.
func DefaultLicensePolicy() (LicensePolicy, error) {
	var p LicensePolicy
	if err := json.Unmarshal(licensePolicyRaw, &p); err != nil {
		return LicensePolicy{}, err
	}
	return p, nil
}

// SBOM is a CycloneDX 1.5 JSON software bill of materials document.
type SBOM struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Version     int            `json:"version"`
	Metadata    BOMMetadata    `json:"metadata"`
	Components  []BOMComponent `json:"components"`
}

// BOMMetadata identifies the root artifact and timestamp of the SBOM.
type BOMMetadata struct {
	Timestamp string       `json:"timestamp"`
	Component BOMComponent `json:"component"`
}

// BOMComponent describes one Go module in CycloneDX 1.5 format.
type BOMComponent struct {
	Type       string          `json:"type"`
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	PURL       string          `json:"purl"`
	Hashes     []BOMHash       `json:"hashes,omitempty"`
	Licenses   []BOMLicenseRef `json:"licenses"`
	Properties []BOMProperty   `json:"properties,omitempty"`
}

// BOMProperty records metadata that is not a component artifact hash.
type BOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BOMHash records a cryptographic hash for a component.
type BOMHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// BOMLicenseRef wraps an SPDX license identifier.
type BOMLicenseRef struct {
	License struct {
		ID string `json:"id"`
	} `json:"license"`
}

// ModuleDep represents one Go module dependency entry.
type ModuleDep struct {
	Path    string
	Version string
	Sum     string
}

func makeLicenseRef(id string) []BOMLicenseRef {
	var ref BOMLicenseRef
	ref.License.ID = id
	return []BOMLicenseRef{ref}
}

// GenerateSBOM builds a CycloneDX 1.5 SBOM for the given root module and
// dependencies and enforces the embedded OSI license allowlist.
func GenerateSBOM(rootPath, rootVersion string, deps []ModuleDep, policy LicensePolicy, now time.Time) (SBOM, error) {
	if rootPath == "" {
		rootPath = "github.com/umairmd385/infraguard"
	}
	if rootVersion == "" {
		rootVersion = "dev"
	}
	rootLic, ok := policy.ModuleLicenses[rootPath]
	if !ok || !slices.Contains(policy.AllowedLicenses, rootLic) {
		return SBOM{}, fmt.Errorf("%w: root module %s has unapproved license %q", ErrLicenseViolation, rootPath, rootLic)
	}

	sorted := slices.Clone(deps)
	slices.SortFunc(sorted, func(a, b ModuleDep) int {
		return strings.Compare(a.Path, b.Path)
	})

	components := make([]BOMComponent, 0, len(sorted))
	for _, d := range sorted {
		lic, known := policy.ModuleLicenses[d.Path]
		if !known || !slices.Contains(policy.AllowedLicenses, lic) {
			return SBOM{}, fmt.Errorf("%w: module %s@%s has unapproved or unknown license %q", ErrLicenseViolation, d.Path, d.Version, lic)
		}
		comp := BOMComponent{
			Type:     "library",
			Name:     d.Path,
			Version:  d.Version,
			PURL:     fmt.Sprintf("pkg:golang/%s@%s", d.Path, d.Version),
			Licenses: makeLicenseRef(lic),
		}
		if d.Sum != "" {
			// Go's h1 sum covers a canonical listing of module files. It is
			// not the SHA-256 of the distributed archive.
			comp.Properties = []BOMProperty{{Name: "go:module:sum", Value: d.Sum}}
		}
		components = append(components, comp)
	}

	return SBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: BOMMetadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Component: BOMComponent{
				Type:     "application",
				Name:     rootPath,
				Version:  rootVersion,
				PURL:     fmt.Sprintf("pkg:golang/%s@%s", rootPath, rootVersion),
				Licenses: makeLicenseRef(rootLic),
			},
		},
		Components: components,
	}, nil
}

// ParseGoModRequirements parses direct and indirect require entries from go.mod bytes.
func ParseGoModRequirements(raw []byte) (rootPath string, deps []ModuleDep, err error) {
	lines := strings.Split(string(raw), "\n")
	inRequire := false
	for _, line := range lines {
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch {
		case fields[0] == "module" && len(fields) == 2:
			rootPath = fields[1]
		case fields[0] == "require" && len(fields) == 2 && fields[1] == "(":
			inRequire = true
		case inRequire && fields[0] == ")":
			inRequire = false
		case fields[0] == "require" && len(fields) == 3:
			deps = append(deps, ModuleDep{Path: fields[1], Version: fields[2]})
		case inRequire && len(fields) >= 2:
			deps = append(deps, ModuleDep{Path: fields[0], Version: fields[1]})
		}
	}
	if rootPath == "" {
		return "", nil, errors.New("go.mod declares no module path")
	}
	return rootPath, deps, nil
}

// BuildInfoSBOM constructs the SBOM from compiled binary debug.BuildInfo metadata.
// If go.mod bytes are provided and BuildInfo carries no dependency list (e.g. go test),
// goModFallback supplies the module inventory.
func BuildInfoSBOM(version string, goModFallback []byte, now time.Time) (SBOM, error) {
	pol, err := DefaultLicensePolicy()
	if err != nil {
		return SBOM{}, err
	}
	rootPath := "github.com/umairmd385/infraguard"
	var deps []ModuleDep
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Path != "" {
			rootPath = bi.Main.Path
		}
		if version == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			version = bi.Main.Version
		}
		for _, m := range bi.Deps {
			target := m
			if m.Replace != nil {
				target = m.Replace
			}
			deps = append(deps, ModuleDep{Path: target.Path, Version: target.Version, Sum: target.Sum})
		}
	}
	if len(deps) == 0 && len(goModFallback) > 0 {
		parsedRoot, parsedDeps, err := ParseGoModRequirements(goModFallback)
		if err != nil {
			return SBOM{}, err
		}
		rootPath = parsedRoot
		deps = parsedDeps
	}
	return GenerateSBOM(rootPath, version, deps, pol, now)
}
