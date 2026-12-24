package netguard

import (
	"testing"

	"github.com/miekg/dns"
)

func TestTXTValueIsTheRawBytes(t *testing.T) {
	const raw = "v=spf1\t\"a\\b\\009\" \x00\xc3\xa9 -all"
	// What the library hands out for those bytes, taken off the wire.
	sent := &dns.TXT{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
		Txt: []string{`v=spf1\009\"a\\b\\009\" \000`, `\195\169 -all`}}
	buf := make([]byte, 512)
	n, err := dns.PackRR(sent, buf, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	rr, _, err := dns.UnpackRR(buf[:n], 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := value(rr); got != raw {
		t.Fatalf("got %q, want %q", got, raw)
	}
}
