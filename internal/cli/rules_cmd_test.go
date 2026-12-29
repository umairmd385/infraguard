package cli

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/umairmd385/infraguard/internal/output"
)

func TestRulesDiscovery(t *testing.T) {
	c, ok := parse([]string{"rules", "--format", "json"})
	if !ok || c.format != "json" {
		t.Fatal("invalid rules command")
	}
	var out, diag bytes.Buffer
	if code := runRules(c.format, &out, output.New(&diag)); code != ExitOK {
		t.Fatalf("%d %s", code, diag.String())
	}
	var doc struct {
		Version int                            `json:"version"`
		Rules   []struct{ ID, Version string } `json:"rules"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Version != 1 || len(doc.Rules) != 7 {
		t.Fatalf("catalogue: %s %v", out.String(), err)
	}
	if _, ok := parse([]string{"rules", "--format", "yaml"}); ok {
		t.Fatal("invalid format accepted")
	}
}
