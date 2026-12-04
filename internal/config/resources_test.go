package config

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// M1A-H02. The structural limits run after the library has built its tree, so
// the byte limit and the library bound resource use. This records that bound:
// measured peaks were about 42 MB and 0.14 s; the thresholds leave headroom.
func TestHostileInputsStayBounded(t *testing.T) {
	fill := func(head, unit, tail string) []byte {
		return []byte(head + strings.Repeat(unit, (MaxBytes-len(head)-len(tail))/len(unit)) + tail)
	}
	for name, data := range map[string][]byte{
		"deep flow":       fill("a: ", "[", ""),
		"deep block":      fill("", "- ", "x"),
		"wide flow":       fill("a: [", "a,", "a]"),
		"duplicate keys":  fill("", "a: 1\n", ""),
		"aliases":         fill("x: &a [1]\ny: [", "*a,", "1]"),
		"comments":        fill("a:\n", "- a # c\n# d\n\n", ""),
		"flow comments":   fill("a: [", "a, # c\n", "a]"),
		"second document": fill("a: 1\n---\nb: [", "a,", "a]"),
		"unterminated":    fill(`a: "`, "a", ""),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		_, err := Parse(data)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		// Generous enough for the race detector and slow CI machines.
		if elapsed > 10*time.Second {
			t.Errorf("%s: took %s", name, elapsed)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 256 {
			t.Errorf("%s: allocated %d MB", name, mb)
		}
	}
}
