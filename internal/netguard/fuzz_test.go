package netguard

import (
	"bytes"
	"testing"

	"github.com/miekg/dns"
)

func FuzzJudge(f *testing.F) {
	q := new(dns.Msg).SetQuestion("app.example.com.", dns.TypeA)
	q.Id = 7
	good := message(q, "app.example.com. 60 IN CNAME e.example.net.", "e.example.net. 60 IN A 93.184.216.34")
	good.Compress = true
	cut := message(q)
	cut.Truncated = true
	for _, m := range []*dns.Msg{good, cut, message(q, aRecord)} {
		f.Add(pack(m))
	}
	f.Add([]byte{0, 7, 0x80, 0, 0, 1, 0xff, 0xff, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		m, v, err := judge(data, q.Question[0], q.Id)
		if v != accepted {
			return
		}
		if err != nil || m.Id != q.Id || !m.Response || len(m.Question) != 1 || m.Question[0].Qtype != dns.TypeA ||
			len(m.Answer)+len(m.Ns)+len(m.Extra) > maxRecords {
			t.Fatalf("accepted %v: %v", err, m)
		}
		for _, rr := range owned(m, q.Question[0].Name, dns.TypeA) {
			value(rr)
		}
	})
}

func FuzzReadHead(f *testing.F) {
	for _, s := range []string{
		"HTTP/1.1 200 OK\r\n\r\nbody", "HTTP/1.1 100 C\r\n\r\nHTTP/1.1 301 M\r\nLocation: /\r\n\r\n",
		"HTTP/1.0 204\r\nA: b\r\n c\r\n\r\n", "HTTP/2.0 200\r\n\r\n", "\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		got, err := readHead(r)
		read := len(data) - r.Len()
		if read > maxHeader {
			t.Fatalf("read %d bytes", read)
		}
		if err == nil && (got.Status < 100 || got.Status > 999 || !bytes.HasSuffix(data[:read], []byte("\r\n\r\n"))) {
			t.Fatalf("%+v after %q", got, data[:read])
		}
	})
}
