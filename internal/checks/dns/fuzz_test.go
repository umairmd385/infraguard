package dns

import "testing"

func FuzzParseCAA(f *testing.F) {
	for _, seed := range []string{
		`0 issue "letsencrypt.org"`,
		`128 issuewild ";"`,
		`0 iodef "mailto:sec@example.com"`,
		`0 customtag value`,
		`999 issue "bad"`,
		"0 issue \"unterminated",
		"",
		"\x00\xff",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _, _, _ = parseCAA(raw)
	})
}
