package offline

import "testing"

// These vectors are independently specified from SemVer 2 and PEP 440 ordering.
func TestEcosystemVersionOrdering(t *testing.T) {
	for _, tc := range []struct {
		ecosystem, a, b string
		order           int
	}{
		{"npm", "1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"cargo", "1.0.0-rc.1", "1.0.0", -1},
		{"golang", "v1.2.3+build", "v1.2.3", 0},
		{"nuget", "1.2.3-beta", "1.2.3", -1},
		{"pypi", "1.0.dev1", "1.0a1", -1},
		{"pypi", "1.0rc1", "1.0", -1},
		{"pypi", "1.0", "1.0.post1", -1},
		{"pypi", "1.0.post1.dev1", "1.0.post1", -1},
		{"pypi", "1!0.1", "999.0", 1},
		{"pypi", "1.0.0", "1.0", 0},
	} {
		if !validEcosystemVersion(tc.ecosystem, tc.a) || !validEcosystemVersion(tc.ecosystem, tc.b) {
			t.Fatalf("unsupported vector %v", tc)
		}
		got := compareEcosystemVersion(tc.ecosystem, tc.a, tc.b)
		if got != tc.order {
			t.Fatalf("%v: %d", tc, got)
		}
	}
	for _, tc := range []struct{ ecosystem, v string }{{"pypi", "1.0+local"}, {"nuget", "1.2.3.4"}, {"maven", "1.0"}, {"npm", "1.2"}, {"cargo", "1.0.0-01"}} {
		if validEcosystemVersion(tc.ecosystem, tc.v) {
			t.Fatalf("accepted unsupported version %v", tc)
		}
	}
	if normalizePackage("pypi", "Example_Package.Name") != "example-package-name" {
		t.Fatal("package normalization")
	}
}
