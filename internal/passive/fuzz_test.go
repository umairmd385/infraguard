package passive

import "testing"

// Provider and discovery-tool responses are hostile input.
func FuzzParseProviderPages(f *testing.F) {
	for _, seed := range []string{
		`{"subdomains":["a","b"],"domain":"example.com","more":true}`,
		`{"result":{"hits":[{"name":"a.example.com"}],"links":{"next":"c"}}}`,
		"a.example.com\nb.example.com\n", ``, `{`, `null`,
	} {
		f.Add([]byte(seed), 200, false, 5)
	}
	f.Fuzz(func(t *testing.T, body []byte, status int, truncated bool, remaining int) {
		if remaining < 0 || remaining > 10_000 {
			return
		}
		for _, parse := range []func(string, int, []byte, bool, int) (ParsedPage, error){
			ShodanAdapter{}.Parse, CensysAdapter{}.Parse, BinAdapter{}.Parse,
		} {
			page, err := parse("example.com", status, body, truncated, remaining)
			if err == nil && len(page.Names) > remaining {
				t.Fatalf("%d names exceed the %d remaining", len(page.Names), remaining)
			}
		}
	})
}
