package authz

import (
	"strings"
	"testing"
)

// O-C1: Check runs several times around every network action.
func BenchmarkCheck(b *testing.B) {
	for name, size := range map[string]int{"small document": 14, "10 MiB document": 10 << 20} {
		b.Run(name, func(b *testing.B) {
			f := newFixture(b)
			f.change(&f.grantsBody, sum(f.txt), sum(strings.Repeat("a", size)))
			f.txt = strings.Repeat("a", size)
			f.flush()
			r := f.mustOpen(newClock())
			for b.Loop() {
				if err := r.Check(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
