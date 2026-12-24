package netguard

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// This file is the only use of the DNS library (ADR-0014).

type verdict int

const (
	discard   verdict = iota // not an answer to our question, or malformed
	truncated                // ours, but cut: retry over TCP
	accepted
)

// judge decides what a reply is. The library accepts false record counts and
// ignores trailing bytes, so completeness is checked here with its decoders.
func judge(buf []byte, q dns.Question, id uint16) (*dns.Msg, verdict, error) {
	if len(buf) < 12 {
		return nil, discard, nil
	}
	flags := binary.BigEndian.Uint16(buf[2:])
	count := func(i int) int { return int(binary.BigEndian.Uint16(buf[i:])) }
	response, opcode := flags&0x8000 != 0, int(flags>>11&0xf)
	if binary.BigEndian.Uint16(buf) != id || !response || opcode != dns.OpcodeQuery || count(4) != 1 {
		return nil, discard, nil
	}
	name, off, err := dns.UnpackDomainName(buf, 12)
	if err != nil || off+4 > len(buf) || !strings.EqualFold(name, q.Name) ||
		binary.BigEndian.Uint16(buf[off:]) != q.Qtype || binary.BigEndian.Uint16(buf[off+2:]) != q.Qclass {
		return nil, discard, nil
	}
	if flags&0x0200 != 0 {
		return nil, truncated, nil
	}
	records := count(6) + count(8) + count(10)
	if records > maxRecords {
		return nil, discard, ErrDNS
	}
	off += 4
	for range records {
		if off >= len(buf) {
			return nil, discard, nil
		}
		if _, off, err = dns.UnpackRR(buf, off); err != nil {
			return nil, discard, nil
		}
	}
	m := new(dns.Msg)
	if off != len(buf) || m.Unpack(buf) != nil {
		return nil, discard, nil
	}
	return m, accepted, nil
}

// owned returns the answer records of one type belonging to name.
func owned(m *dns.Msg, name string, qtype uint16) (out []dns.RR) {
	for _, rr := range m.Answer {
		h := rr.Header()
		if h.Rrtype == qtype && h.Class == dns.ClassINET && strings.EqualFold(h.Name, name) {
			out = append(out, rr)
		}
	}
	return out
}

// address converts the library's address bytes without importing net here.
func address(b []byte) (string, bool) {
	a, ok := netip.AddrFromSlice(b)
	return a.String(), ok
}

// value is a record's data in presentation form.
func value(rr dns.RR) (string, bool) {
	switch r := rr.(type) {
	case *dns.A:
		return address(r.A)
	case *dns.AAAA:
		return address(r.AAAA)
	case *dns.TXT:
		return unescape(strings.Join(r.Txt, "")), true
	}
	return strings.TrimPrefix(rr.String(), rr.Header().String()), true
}

// unescape undoes the library's presentation escapes (\X and \DDD), giving the
// bytes the record holds. Joined strings stay valid: no escape spans two.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			c = s[i]
			if i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i:i+3], 10, 8); err == nil {
					c, i = byte(n), i+2
				}
			}
		}
		out = append(out, c)
	}
	return string(out)
}

// rcodeOutcome names a resolver failure (ADR-0010), or is empty for a reply
// that read can interpret.
func rcodeOutcome(m *dns.Msg) string {
	if m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError {
		return ""
	}
	if name, ok := dns.RcodeToString[m.Rcode]; ok {
		return strings.ToLower(name)
	}
	return "error"
}
