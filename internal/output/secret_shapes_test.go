package output

import (
	"strings"
	"testing"
)

func TestGitLabTokenRedaction(t *testing.T) {
	token := "glpat-" + "Ab12Cd34Ef56Gh78Ij90"
	got := Redact("artifact-" + token + ".txt")
	if strings.Contains(got, token) {
		t.Fatal("token was not masked")
	}
}

func TestProviderTokenPunctuationRedaction(t *testing.T) {
	for _, token := range []string{
		"glpat-" + strings.Repeat("-", 20),
		"xoxb-" + strings.Repeat("-", 20),
		"glpat-" + strings.Repeat("A", 19) + "_-",
	} {
		got := Redact("artifact_" + token + ".txt")
		if strings.Contains(got, token) || !strings.Contains(got, mask) {
			t.Fatal("provider token was not fully masked")
		}
	}
}
