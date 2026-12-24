package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/findings"
)

func TestTooManyDKIMSelectorsAreRejected(t *testing.T) {
	list := func(n int) string {
		var s []string
		for i := range n {
			s = append(s, fmt.Sprintf("s%d", i))
		}
		// A repeat costs nothing: the check asks each selector once.
		return "[" + strings.Join(append(s, "S0"), ", ") + "]"
	}
	for n, ok := range map[int]bool{findings.MaxObservations: true, findings.MaxObservations + 1: false} {
		body := strings.Replace(minimal, "domains: [example.com]", "domains: [example.com]\n  dkim_selectors:\n    example.com: "+list(n), 1)
		if body == minimal {
			t.Fatal("fixture changed")
		}
		if _, err := Parse([]byte(body)); (err == nil) != ok {
			t.Errorf("%d selectors: %v", n, err)
		}
	}
}
