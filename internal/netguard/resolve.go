package netguard

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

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
func (g *Guard) Addresses(ctx context.Context, h Handle) (_ []netip.Addr, failed error) {
	defer h.note(&failed)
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
		return nil, errors.Join(ErrBlocked, g.record("blocked",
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
		// The ledger records the same reading of the reply that is used here.
		m, err := g.exchange(ctx, h, current, qtype, func(m *dns.Msg) string {
			return read(m, current, qtype, maps.Clone(seen), len(out.Aliases)).outcome
		})
		if err != nil {
			return Answer{}, err
		}
		got := read(m, current, qtype, seen, len(out.Aliases))
		if got.outcome == "invalid" {
			return Answer{}, ErrDNS
		}
		out.AD = m.AuthenticatedData
		current = got.name
		out.Aliases = append(out.Aliases, got.aliases...)
		if got.outcome != "alias" {
			out.Outcome, out.Records = got.outcome, got.records
			return out, nil
		}
	}
}

// reading is what one accepted reply says about the name asked for.
type reading struct {
	outcome string // answer, nodata, nxdomain, alias (ask again at name) or invalid
	name    string // where the alias chain ends in this reply
	aliases []string
	records []Record
}

// read follows the alias chain in m from name. An alias owner that also holds
// address data, or data of the type asked for, contradicts itself.
func read(m *dns.Msg, name string, qtype uint16, seen map[string]bool, followed int) reading {
	invalid := reading{outcome: "invalid"}
	out := reading{name: name}
	for {
		aliases := owned(m, out.name, dns.TypeCNAME)
		if len(aliases) == 0 {
			break
		}
		for _, other := range []uint16{dns.TypeA, dns.TypeAAAA, qtype} {
			if other != dns.TypeCNAME && len(owned(m, out.name, other)) > 0 {
				return invalid
			}
		}
		// A name has one alias, whether it is followed or is the answer.
		cname, ok := aliases[0].(*dns.CNAME)
		if !ok || len(aliases) > 1 {
			return invalid
		}
		if qtype == dns.TypeCNAME {
			break
		}
		if seen[strings.ToLower(cname.Target)] || followed+len(out.aliases) == maxAliases {
			return invalid
		}
		out.name = cname.Target
		seen[strings.ToLower(out.name)] = true
		out.aliases = append(out.aliases, strings.TrimSuffix(strings.ToLower(out.name), "."))
	}
	if m.Rcode == dns.RcodeNameError {
		out.outcome = "nxdomain"
		return out
	}
	for _, rr := range owned(m, out.name, qtype) {
		v, ok := value(rr)
		if !ok {
			return invalid
		}
		out.records = append(out.records, Record{dns.TypeToString[qtype], v})
	}
	switch {
	case len(out.records) > 0:
		out.outcome = "answer"
	case len(out.aliases) > 0:
		out.outcome = "alias"
	default:
		out.outcome = "nodata"
	}
	return out
}

// exchange gets one usable reply: over UDP, over TCP if that is truncated, and
// once more if nothing came back.
func (g *Guard) exchange(ctx context.Context, h *handle, name string, qtype uint16, classify func(*dns.Msg) string) (*dns.Msg, error) {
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
		m, v, err := g.send(ctx, h, "udp", packed, q, classify)
		if err == nil && v == truncated {
			m, v, err = g.send(ctx, h, "tcp", packed, q, classify)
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

var (
	errNoReply = errors.New("no reply")
	errTimeout = fmt.Errorf("%w in time", errNoReply)
)

// noReply distinguishes running out of time from any other failure.
func noReply(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return errTimeout
	}
	return errNoReply
}

// send is one datagram or connection, recorded before and after.
func (g *Guard) send(ctx context.Context, h *handle, network string, packed []byte, q *dns.Msg, classify func(*dns.Msg) string) (*dns.Msg, verdict, error) {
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
	if err := g.record("query", record); err != nil {
		return nil, discard, err
	}
	var refused error
	m, v, discarded, err := g.roundTrip(ctx, network, packed, q, sent, func(ctx context.Context) error {
		refused = g.mayAct(ctx, h)
		return refused
	})
	outcome := "failed"
	switch {
	case refused != nil:
		outcome = "not-sent"
	case errors.Is(err, errTimeout):
		outcome = "timeout"
	case errors.Is(err, ErrDNS):
		outcome = "invalid"
	case err != nil:
	case v == truncated:
		outcome = "truncated"
	case v == accepted:
		if outcome = rcodeOutcome(m); outcome == "" {
			outcome = classify(m)
		}
	}
	record["outcome"], record["discarded"] = outcome, strconv.Itoa(discarded)
	aerr := g.record("query", record)
	if refused != nil {
		return nil, discard, errors.Join(refused, aerr)
	}
	if aerr != nil {
		return nil, discard, aerr
	}
	return m, v, err
}

// roundTrip talks to the resolver on a socket of its own. A connected socket
// receives only from that address and port.
func (g *Guard) roundTrip(ctx context.Context, network string, packed []byte, q *dns.Msg, sent func(), mayAct func(context.Context) error) (*dns.Msg, verdict, int, error) {
	ctx, cancel := context.WithTimeout(ctx, g.run.Settings().Assessment.DNSTimeout)
	defer cancel()
	// A TCP connection is itself traffic; a UDP socket sends only on Write.
	var dialer net.Dialer
	if network == "tcp" {
		dialer.Control = func(string, string, syscall.RawConn) error { return mayAct(ctx) }
	}
	conn, err := dialer.DialContext(ctx, network, g.resolver.String())
	if err != nil {
		return nil, discard, 0, noReply(err)
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	out := packed
	if network == "tcp" {
		out = append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...)
	}
	if err := mayAct(ctx); err != nil {
		return nil, discard, 0, err
	}
	_, err = conn.Write(out)
	sent()
	if err != nil {
		return nil, discard, 0, noReply(err)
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
			if ctx.Err() == context.DeadlineExceeded {
				err = ctx.Err()
			}
			return nil, discard, discarded, noReply(err)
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
