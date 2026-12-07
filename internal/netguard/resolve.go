package netguard

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"example.invalid/infraguard/internal/netaddr"
)

// RESOURCE-LIMITS.
const (
	maxDNSQueries = 50000
	maxRecords    = 100
	maxDiscarded  = 20
	maxAliases    = 8
	maxMessage    = 1<<16 - 1
)

// Resolution errors.
var (
	ErrResolver    = errors.New("no usable resolver")
	ErrDNS         = errors.New("name resolution failed")
	ErrQueryBudget = errors.New("DNS query budget for the run is spent")
	ErrBlocked     = errors.New("target resolves to a forbidden address")
)

// resolvConf is replaced only by this package's tests.
var resolvConf = "/etc/resolv.conf"

// Answer is what the resolver said. It authorizes nothing.
type Answer struct {
	Outcome string // answer, nodata or nxdomain
	Records []Record
	Aliases []string // the CNAME chain, in order
	AD      bool     // the resolver's claim of DNSSEC validation
}

// Record is one record's data.
type Record struct{ Type, Value string }

func (a Answer) clone() Answer {
	a.Records, a.Aliases = slices.Clone(a.Records), slices.Clone(a.Aliases)
	return a
}

// systemResolver takes the first nameserver only; a refused one is not skipped.
func systemResolver() (netip.AddrPort, error) {
	var none netip.AddrPort
	f, err := os.Open(resolvConf)
	if err != nil {
		return none, ErrResolver
	}
	defer f.Close()
	lines := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) == 0 || fields[0] != "nameserver" {
			continue
		}
		if len(fields) < 2 {
			return none, ErrResolver
		}
		if _, err := netip.ParseAddr(fields[1]); err != nil {
			return none, ErrResolver
		}
		ap, err := netaddr.ParseResolver(fields[1])
		if err != nil {
			return none, ErrResolver
		}
		return ap, nil
	}
	return none, ErrResolver
}

// Resolver is the one resolver this run uses.
func (g *Guard) Resolver() netip.AddrPort { return g.resolver }

// Query asks for one record type of a name the handle grants. The first
// answer for a name and type is kept for the whole run.
func (g *Guard) Query(ctx context.Context, h Handle, name, typ string) (Answer, error) {
	return perform(ctx, g, h, "dns:"+name+":"+typ, func(ctx context.Context) (Answer, error) {
		key := name + " " + typ
		g.mu.Lock()
		kept, ok := g.answers[key]
		g.mu.Unlock()
		if ok {
			return kept.clone(), nil
		}
		got, err := g.resolve(ctx, h.h, name, dns.StringToType[typ])
		if err != nil {
			return Answer{}, err
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if first, ok := g.answers[key]; ok {
			return first.clone(), nil // a concurrent query got there first
		}
		g.answers[key] = got
		return got.clone(), nil
	})
}

// Addresses resolves the handle's asset to the destinations pinned for the
// run. Both families must resolve and every address must be permitted.
func (g *Guard) Addresses(ctx context.Context, h Handle) ([]netip.Addr, error) {
	if h.h == nil {
		return nil, g.refuse("", "", "")
	}
	var out []netip.Addr
	for _, typ := range []string{"A", "AAAA"} {
		a, err := g.Query(ctx, h, h.h.asset, typ)
		if err != nil {
			return nil, err
		}
		for _, r := range a.Records {
			addr, err := netip.ParseAddr(r.Value)
			if err != nil {
				return nil, ErrDNS
			}
			if addr = addr.Unmap(); !slices.Contains(out, addr) {
				out = append(out, addr)
			}
		}
	}
	if len(out) == 0 {
		return nil, ErrDNS
	}
	if !g.permit(out) {
		return nil, errors.Join(ErrBlocked, g.store.Audit("blocked",
			map[string]string{"check": h.h.check, "asset": h.h.asset, "reason": "destination"}))
	}
	return out, nil
}

// resolve follows aliases, asking again where a reply stops at one.
func (g *Guard) resolve(ctx context.Context, h *handle, name string, qtype uint16) (Answer, error) {
	var out Answer
	current := dns.Fqdn(name)
	seen := map[string]bool{strings.ToLower(current): true}
	for {
		m, err := g.exchange(ctx, h, current, qtype)
		if err != nil {
			return Answer{}, err
		}
		out.AD = m.AuthenticatedData
		asked := current
		for qtype != dns.TypeCNAME {
			aliases := owned(m, current, dns.TypeCNAME)
			if len(aliases) == 0 {
				break
			}
			cname, ok := aliases[0].(*dns.CNAME)
			if !ok || len(aliases) > 1 || seen[strings.ToLower(cname.Target)] || len(out.Aliases) == maxAliases {
				return Answer{}, ErrDNS
			}
			current = cname.Target
			seen[strings.ToLower(current)] = true
			out.Aliases = append(out.Aliases, strings.TrimSuffix(strings.ToLower(current), "."))
		}
		if m.Rcode == dns.RcodeNameError {
			out.Outcome = "nxdomain"
			return out, nil
		}
		for _, rr := range owned(m, current, qtype) {
			v, ok := value(rr)
			if !ok {
				return Answer{}, ErrDNS
			}
			out.Records = append(out.Records, Record{dns.TypeToString[qtype], v})
		}
		switch {
		case len(out.Records) > 0:
			out.Outcome = "answer"
			return out, nil
		case current == asked:
			out.Outcome = "nodata"
			return out, nil
		}
	}
}

// exchange gets one usable reply: over UDP, over TCP if that is truncated, and
// once more if nothing came back.
func (g *Guard) exchange(ctx context.Context, h *handle, name string, qtype uint16) (*dns.Msg, error) {
	var id [2]byte
	_, _ = rand.Read(id[:]) // does not fail
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.Id, q.AuthenticatedData = binary.BigEndian.Uint16(id[:]), true
	packed, err := q.Pack()
	if err != nil {
		return nil, ErrDNS
	}
	retries := g.run.Settings().Assessment.DNSRetries
	for attempt := 0; ; attempt++ {
		m, v, err := g.send(ctx, h, "udp", packed, q)
		if err == nil && v == truncated {
			m, v, err = g.send(ctx, h, "tcp", packed, q)
		}
		switch {
		case err == nil && v == accepted:
			if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
				return nil, ErrDNS
			}
			return m, nil
		case err == nil:
			return nil, ErrDNS // truncated even over TCP
		case errors.Is(err, errNoReply) && attempt < retries && ctx.Err() == nil:
			continue
		}
		if errors.Is(err, errNoReply) {
			return nil, ErrDNS
		}
		return nil, err
	}
}

var errNoReply = errors.New("no reply")

// send is one datagram or connection, recorded before and after.
func (g *Guard) send(ctx context.Context, h *handle, network string, packed []byte, q *dns.Msg) (*dns.Msg, verdict, error) {
	sent, err := g.budget(ctx, limit{"dns", g.rates.dns})
	if err != nil {
		return nil, discard, err
	}
	defer sent()
	if g.queries.Add(1) > g.maxQueries {
		return nil, discard, ErrQueryBudget
	}
	record := map[string]string{
		"check": h.check, "asset": h.asset, "name": clip(q.Question[0].Name),
		"qtype": dns.TypeToString[q.Question[0].Qtype], "resolver": g.resolver.String(), "transport": network,
	}
	if err := g.store.Audit("query", record); err != nil {
		return nil, discard, err
	}
	m, v, discarded, err := g.roundTrip(ctx, network, packed, q, sent)
	outcome := "failed"
	switch {
	case err != nil:
	case v == truncated:
		outcome = "truncated"
	case v == accepted:
		outcome = replyOutcome(m)
	}
	record["outcome"], record["discarded"] = outcome, strconv.Itoa(discarded)
	if aerr := g.store.Audit("query", record); aerr != nil {
		return nil, discard, aerr
	}
	return m, v, err
}

// roundTrip talks to the resolver on a socket of its own. A connected socket
// receives only from that address and port.
func (g *Guard) roundTrip(ctx context.Context, network string, packed []byte, q *dns.Msg, sent func()) (*dns.Msg, verdict, int, error) {
	ctx, cancel := context.WithTimeout(ctx, g.run.Settings().Assessment.DNSTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, network, g.resolver.String())
	if err != nil {
		return nil, discard, 0, errNoReply
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	out := packed
	if network == "tcp" {
		out = append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...)
	}
	_, err = conn.Write(out)
	sent()
	if err != nil {
		return nil, discard, 0, errNoReply
	}
	buf := make([]byte, maxMessage)
	for discarded := 0; ; {
		var n int
		if network == "tcp" {
			if _, err = io.ReadFull(conn, buf[:2]); err == nil {
				n, err = io.ReadFull(conn, buf[:binary.BigEndian.Uint16(buf)])
			}
		} else {
			n, err = conn.Read(buf)
		}
		if err != nil {
			return nil, discard, discarded, errNoReply
		}
		m, v, err := judge(buf[:n], q.Question[0], q.Id)
		if err != nil || v != discard {
			return m, v, discarded, err
		}
		if discarded++; discarded > maxDiscarded {
			return nil, discard, discarded, ErrDNS
		}
	}
}
