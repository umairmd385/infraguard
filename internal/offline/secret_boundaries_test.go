package offline

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProviderTokenBoundaries(t *testing.T) {
	gitlab := "glpat-" + strings.Repeat("A", 18) + "_-"
	slack := "xoxb-" + strings.Repeat("B", 19) + "-"
	for _, tc := range []struct {
		name, input, rule string
		want              int
	}{
		{"gitlab start end", gitlab, "secret-gitlab-token", 1},
		{"slack start end", slack, "secret-slack-token", 1},
		{"whitespace", "  " + gitlab + "  ", "secret-gitlab-token", 1},
		{"quotes", "\"" + slack + "\"", "secret-slack-token", 1},
		{"punctuation", "(" + gitlab + "),", "secret-gitlab-token", 1},
		{"short", "glpat-" + strings.Repeat("A", 19), "secret-gitlab-token", 0},
		{"invalid character", "xoxb-" + strings.Repeat("B", 10) + "!" + strings.Repeat("B", 9), "secret-slack-token", 0},
		{"lookalike", "prefix" + gitlab, "secret-gitlab-token", 0},
		{"slack word suffix", slack + "_suffix", "secret-slack-token", 0},
		{"unsupported", "xoxz-" + strings.Repeat("B", 20), "secret-slack-token", 0},
		{"backspace", "glpat-" + strings.Repeat("A", 19) + "\x08", "secret-gitlab-token", 0},
		{"duplicates", gitlab + " " + gitlab, "secret-gitlab-token", 1},
		{"multiple lines", slack + "\n" + slack, "secret-slack-token", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := assessor{seen: map[string]bool{}}
			a.secrets("config.env", []byte(tc.input))
			n := 0
			for _, f := range a.Findings {
				if f.RuleID == tc.rule {
					n++
				}
			}
			if n != tc.want {
				t.Fatalf("got %d findings, want %d", n, tc.want)
			}
			raw, err := json.Marshal(a.Findings)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), gitlab) || strings.Contains(string(raw), slack) {
				t.Fatal("finding exposed synthetic credential")
			}
		})
	}
}

func TestProviderTokenInPathIsRedacted(t *testing.T) {
	token := "glpat-" + strings.Repeat("-", 20)
	a := assessor{seen: map[string]bool{}}
	a.secrets("artifact_"+token+".env", []byte(token))
	raw, err := json.Marshal(a.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Findings) != 1 || strings.Contains(string(raw), token) {
		t.Fatal("missing finding or exposed synthetic token")
	}
}
