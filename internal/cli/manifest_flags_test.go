package cli

import "testing"

func TestManifestFlags(t *testing.T) {
	for _, format := range []string{"json", "html", "sarif", "markdown", "csv", "junit", "jsonl"} {
		if _, ok := parseOffline([]string{"--manifest", "manifest.json", "--format", format, "--baseline", "old.json"}); !ok {
			t.Errorf("rejected %s", format)
		}
	}
	for _, args := range [][]string{
		{"--manifest", "m", "--path", "p"},
		{"--path", "p", "--baseline", "b"},
		{"--manifest", "m", "--format", "unknown"},
		{"--manifest", "m", "--advisories", "a"},
		{"--manifest", "m", "--manifest", "n"},
		{"--manifest", "m", "--workers", "5"},
		{"--path", "p", "--workers", "1"},
	} {
		if _, ok := parseOffline(args); ok {
			t.Errorf("accepted %v", args)
		}
	}
}
