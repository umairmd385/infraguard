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
