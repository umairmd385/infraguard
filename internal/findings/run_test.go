package findings

import (
	"fmt"
	"testing"
)

// With more checks than 2000 places hold 200 of each, the most severe still win,
// and a check's own first 200 go before another's surplus.
func TestAddRunChoosesWhatTheLimitKeeps(t *testing.T) {
	var list []Finding
	add := func(check, severity string, n int) {
		for i := range n {
			in := input()
			in.CheckID, in.Key, in.Severity = check, fmt.Sprintf("%s-%d", check, i), severity
			f, err := New(in)
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, f)
		}
	}
	for i := range 11 {
		add(fmt.Sprintf("c%02d", i), "low", 200)
	}
	add("last", "critical", 3)
	var c Collector
	if c.AddRun(list) {
		t.Fatal("refused as invalid")
	}
	critical := 0
	for _, f := range c.Findings() {
		if f.Severity == "critical" {
			critical++
		}
	}
	if len(c.Findings()) != MaxFindings || critical != 3 || c.Omitted().Findings != 203 {
		t.Fatalf("%d kept, %d critical, %d omitted", len(c.Findings()), critical, c.Omitted().Findings)
	}
}
