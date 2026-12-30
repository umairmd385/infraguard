package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every command line a user can copy from the help or the guide must parse, and
// a --config in it must be a file that init writes.
func TestDocumentedCommandsParse(t *testing.T) {
	written := []string{"host.yaml", "baseline.yaml", "web.yaml", "private.yaml", "aws.yaml", "k8s.yaml", "active.yaml"}
	var lines []string
	for _, c := range commandDocs {
		lines = append(lines, c.Examples...)
	}
	pages, err := filepath.Glob("../../docs/guide/*.md")
	if err != nil || len(pages) == 0 {
		t.Fatalf("no guide pages: %v", err)
	}
	for _, page := range append(pages, "../../README.md") {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		fenced := false
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\\\n", " "), "\n") {
			if strings.HasPrefix(line, "```") {
				fenced = !fenced
			} else if fenced {
				lines = append(lines, line)
			}
		}
	}
	comment := regexp.MustCompile(`\s+#.*$`)
	// quoted values, then <placeholders>, become one plain word
	word := regexp.MustCompile(`"[^"]*"|'[^']*'|<[^>]*>`)
	checked := 0
	for _, line := range lines {
		start := strings.Index(line, "infraguard ")
		if start != 0 {
			continue
		}
		cmd := word.ReplaceAllString(comment.ReplaceAllString(line, ""), "x")
		cmd, _, _ = strings.Cut(cmd, " >")
		cmd, _, _ = strings.Cut(cmd, " |")
		cmd, _, _ = strings.Cut(cmd, " &&")
		args := strings.Fields(cmd)[1:]
		if len(args) > 0 && slices.Contains([]string{"report", "diff", "history", "correlate", "anchor"}, args[0]) {
			var valid bool
			args, _, valid = extractDecryptKey(args)
			if !valid {
				t.Errorf("invalid decryption flag: %s", line)
				continue
			}
		}
		c, ok := parse(args)
		if !ok {
			t.Errorf("does not parse: %s", line)
			continue
		}
		checked++
		if c.config != "" && !slices.Contains(written, c.config) {
			t.Errorf("init writes no %s: %s", c.config, line)
		}
	}
	if checked < 30 {
		t.Fatalf("only %d command lines checked", checked)
	}
}
