package infra

import "testing"

// A file the run keeps a copy of must be one JSON value and nothing else.
func TestParseSnapshotRefusesTrailingData(t *testing.T) {
	parsers := map[string]func([]byte) error{
		"aws":  func(raw []byte) error { _, err := ParseAWSSnapshot(raw); return err },
		"k8s":  func(raw []byte) error { _, err := ParseK8sSnapshot(raw); return err },
		"host": func(raw []byte) error { _, err := ParseHostSnapshot(raw); return err },
	}
	for kind, parse := range parsers {
		for _, raw := range []string{"{}}", "{}]", "{}}secret", "{}]{}", "{}{}", "{} x"} {
			if parse([]byte(raw)) == nil {
				t.Errorf("%s: %q accepted", kind, raw)
			}
		}
		if err := parse([]byte("{}\n \t\r\n")); err != nil {
			t.Errorf("%s: trailing space refused: %v", kind, err)
		}
	}
}
