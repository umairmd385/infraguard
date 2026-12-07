package findings

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// C-1: whatever NewEvidence returns must pass Verify, wherever the cut lands.
func TestTruncationAtEveryOffsetStillVerifies(t *testing.T) {
	const secret = "SYNTHETICSECRET"
	for name, middle := range map[string]string{
		"password":        " password=" + secret + "; ",
		"quoted password": ` password="` + secret + ` two words" `,
		"marker":          " token=[REDACTED]; ",
		"url credentials": " https://u:" + secret + "@host.example/x ",
		"aws key shape":   " AKIAABCDEFGHIJKLMNOPQ ",
		"bearer":          " Bearer abcdefgh12345678 ",
		"multibyte":       " sig=é€" + secret + "; ",
	} {
		truncated := 0
		for pad := 5975; pad <= 6025; pad++ {
			v := strings.Repeat("a ", pad/2) + strings.Repeat("a", pad%2) + middle + strings.Repeat("b ", 3000)
			e, err := NewEvidence("dns_record", map[string]string{"name": "n.example", "value": v}, at)
			if err != nil {
				t.Fatalf("%s pad %d: %v", name, pad, err)
			}
			if e.Truncated {
				truncated++
			}
			if err := e.Verify(); err != nil {
				t.Fatalf("%s pad %d: own output refused: %q", name, pad, tail(e.Data["value"]))
			}
			if strings.Contains(e.Data["value"], secret) || size(e.Data) > MaxEvidence || !utf8.ValidString(e.Data["value"]) {
				t.Fatalf("%s pad %d: unsafe or oversized: %q", name, pad, tail(e.Data["value"]))
			}
		}
		if truncated == 0 {
			t.Errorf("%s: setup never truncated", name)
		}
	}
}

func tail(s string) string { return s[max(0, len(s)-40):] }

// A record without its identifying field is refused at construction, not later.
func TestNewEvidenceRefusesWhatVerifyWouldRefuse(t *testing.T) {
	for _, data := range []map[string]string{{"value": "x"}, {"name": " ", "value": "x"}} {
		if e, err := NewEvidence("dns_record", data, at); err == nil {
			t.Errorf("%v constructed but Verify=%v", data, e.Verify())
		}
	}
}

func FuzzNewEvidenceVerifies(f *testing.F) {
	for _, s := range []string{"password=a", `token="`, "AKIAABCDEFGHIJKLMNOP", "://u@", "-----BEGIN PRIVATE KEY-----",
		"authorization: bearer x", "cookie: a", "//x?y", "[REDACTED"} {
		f.Add(s, 700)
	}
	f.Fuzz(func(t *testing.T, s string, repeat int) {
		if repeat < 0 || repeat > 4000 || len(s) > 64 {
			return
		}
		v := strings.Repeat(s, repeat%1200+1)
		e, err := NewEvidence("dns_record", map[string]string{"name": "n", "value": v}, at)
		if err != nil {
			return
		}
		if e.Verify() != nil || size(e.Data) > MaxEvidence {
			t.Fatalf("constructed record fails: %q x %d", s, repeat%1200+1)
		}
	})
}
