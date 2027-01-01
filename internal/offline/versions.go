package offline

import (
	"regexp"
	"strings"

	"golang.org/x/mod/semver"
)

var registryName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$`)
var safePURL = regexp.MustCompile(`^[A-Za-z0-9._/@+:!~-]{1,512}$`)
var pythonSeparators = regexp.MustCompile(`[-_.]+`)

// Supported PEP 440 spelling is deliberately canonical and excludes local
// versions, alternate spellings and implicit numeric suffixes.
var pythonVersion = regexp.MustCompile(`^(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+){0,5})(?:(a|b|rc)([0-9]+))?(?:\.post([0-9]+))?(?:\.dev([0-9]+))?$`)
var fullSemver = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

func normalizePackage(ecosystem, name string) string {
	switch ecosystem {
	case "pypi":
		return pythonSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case "nuget":
		return strings.ToLower(name)
	default:
		return name
	}
}

func validEcosystemVersion(ecosystem, v string) bool {
	if len(v) == 0 || len(v) > 128 {
		return false
	}
	switch ecosystem {
	case "golang", "npm", "cargo":
		return fullSemver.MatchString(v) && semver.IsValid("v"+strings.TrimPrefix(v, "v"))
	case "nuget":
		// Restrict to three-component SemVer 2 versions with lowercase
		// prerelease labels. NuGet's four-component forms remain unsupported.
		return !strings.HasPrefix(v, "v") && v == strings.ToLower(v) && fullSemver.MatchString(v) && semver.IsValid("v"+v)
	case "pypi":
		return pythonVersion.MatchString(v)
	default:
		return false
	}
}

func decimalCompare(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}

func comparePython(a, b string) int {
	x, y := pythonVersion.FindStringSubmatch(a), pythonVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0
	}
	if c := decimalCompare(x[1], y[1]); c != 0 {
		return c
	}
	xr, yr := strings.Split(x[2], "."), strings.Split(y[2], ".")
	for i := 0; i < max(len(xr), len(yr)); i++ {
		u, v := "0", "0"
		if i < len(xr) {
			u = xr[i]
		}
		if i < len(yr) {
			v = yr[i]
		}
		if c := decimalCompare(u, v); c != 0 {
			return c
		}
	}
	// PEP 440 places a dev release with no pre/post before prereleases.
	preRank := func(m []string) int {
		switch m[3] {
		case "a":
			return 1
		case "b":
			return 2
		case "rc":
			return 3
		}
		if m[5] == "" && m[6] != "" {
			return 0
		}
		return 4
	}
	xp, yp := preRank(x), preRank(y)
	if xp < yp {
		return -1
	}
	if xp > yp {
		return 1
	}
	if c := decimalCompare(x[4], y[4]); c != 0 {
		return c
	}
	if (x[5] == "") != (y[5] == "") {
		if x[5] == "" {
			return -1
		}
		return 1
	}
	if c := decimalCompare(x[5], y[5]); c != 0 {
		return c
	}
	if (x[6] == "") != (y[6] == "") {
		if x[6] == "" {
			return 1
		}
		return -1
	}
	return decimalCompare(x[6], y[6])
}

func compareEcosystemVersion(ecosystem, a, b string) int {
	if !validEcosystemVersion(ecosystem, a) || !validEcosystemVersion(ecosystem, b) {
		return 0
	}
	if ecosystem == "pypi" {
		return comparePython(a, b)
	}
	return semver.Compare("v"+strings.TrimPrefix(a, "v"), "v"+strings.TrimPrefix(b, "v"))
}
