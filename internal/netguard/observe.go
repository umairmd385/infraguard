package netguard

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"time"
)

// The resolution observation API and the guard's evidence (M2-0 P11,
// docs/RESOLUTION-OBSERVATION.md). What a handle completed is recorded by the
// guard, from operations that finished and were on record; a check's word is not
// part of it.

// Family is what the resolver said of one address type. Outcome is only ever
// set by a reply: a failed lookup is an error, never an empty Family.
type Family struct {
	Outcome string // answer, nodata or nxdomain
	Count   int
}

// Resolution is what a name resolves to, absence and blocking included. Every
// slice is the caller's own.
type Resolution struct {
	Name      string
	A, AAAA   Family
	Aliases   []string     // names, validated
	Addresses []netip.Addr // permitted, A before AAAA
	Blocked   []netip.Addr // refused by destination policy; Addresses is then empty
}

var aliasName = regexp.MustCompile(`^[a-z0-9_.-]{1,253}$`)

// Resolve states what the handle's asset resolves to. It asks for A and AAAA
// through Query, so both must be granted and both are counted, shared and
// recorded as usual. Absence is a result; any failure is an error, and what
// completed before it stays evidence.
func (g *Guard) Resolve(ctx context.Context, h Handle) (_ Resolution, failed error) {
	defer h.note(&failed)
	if h.h == nil {
		return Resolution{}, g.refuse("", "", "")
	}
	res := Resolution{Name: h.h.asset}
	var all []netip.Addr
	for _, typ := range []string{"A", "AAAA"} {
		a, err := g.Query(ctx, h, h.h.asset, typ)
		if err != nil {
			return Resolution{}, err
		}
		fam := Family{Outcome: a.Outcome}
		for _, r := range a.Records {
			addr, err := netip.ParseAddr(r.Value)
			if err != nil {
				return Resolution{}, ErrDNS
			}
			fam.Count++
			if addr = addr.Unmap(); !slices.Contains(all, addr) {
				all = append(all, addr)
			}
		}
		for _, alias := range a.Aliases {
			if !aliasName.MatchString(alias) {
				return Resolution{}, ErrDNS
			}
			if !slices.Contains(res.Aliases, alias) {
				res.Aliases = append(res.Aliases, alias)
			}
		}
		if typ == "A" {
			res.A = fam
		} else {
			res.AAAA = fam
		}
	}
	if len(all) > 0 && !g.permit(all) {
		for _, a := range all {
			if !g.permit([]netip.Addr{a}) {
				res.Blocked = append(res.Blocked, a)
			}
		}
		if len(res.Blocked) == 0 {
			res.Blocked = slices.Clone(all)
		}
		if err := g.record("blocked", map[string]string{"check": h.h.check, "asset": h.h.asset, "reason": "destination"}); err != nil {
			return Resolution{}, errors.Join(ErrBlocked, err)
		}
		return res, nil
	}
	res.Addresses = all
	return res, nil
}

// complete notes that an operation finished under the handle, with its outcome.
func (h Handle) complete(member, outcome string) {
	if h.h == nil {
		return
	}
	h.h.guard.mu.Lock()
	defer h.h.guard.mu.Unlock()
	if h.h.done == nil {
		h.h.done, h.h.doneAt = map[string]string{}, map[string]time.Time{}
	}
	h.h.done[member] = outcome
	if _, seen := h.h.doneAt[member]; !seen {
		h.h.doneAt[member] = time.Now() // the first time the guard saw it complete
	}
}

// Observed says what the guard saw complete under the handle for a member: a
// query ("dns:NAME:TYPE", outcome answer, nodata or nxdomain), a handshake
// ("tls:ADDR", verified or unverified; "tls:ADDR:VERSION", the negotiation), or
// a request ("http:ADDR", the status). A failed, refused or abandoned operation
// leaves nothing. The evidence outlives the handle.
func (h Handle) Observed(member string) (string, bool) {
	if h.h == nil {
		return "", false
	}
	h.h.guard.mu.Lock()
	defer h.h.guard.mu.Unlock()
	outcome, ok := h.h.done[member]
	return outcome, ok
}

// Population is the asset's addresses, if the guard's own evidence lists all of
// them: both families answered, the handle could have asked both, there is at
// least one address and every one is permitted. Otherwise it is not known, and
// an empty list proves nothing.
func (g *Guard) Population(h Handle) ([]netip.Addr, bool) {
	if h.h == nil {
		return nil, false
	}
	asset := h.h.asset
	g.mu.Lock()
	granted := g.handles[h.h] && slices.Contains(h.h.ops, "dns:"+asset+":A") && slices.Contains(h.h.ops, "dns:"+asset+":AAAA")
	a, okA := g.answers[asset+" A"]
	b, okB := g.answers[asset+" AAAA"]
	g.mu.Unlock()
	if !granted || !okA || !okB {
		return nil, false
	}
	var out []netip.Addr
	for _, r := range append(slices.Clone(a.Records), b.Records...) {
		addr, err := netip.ParseAddr(r.Value)
		if err != nil {
			return nil, false
		}
		if addr = addr.Unmap(); !slices.Contains(out, addr) {
			out = append(out, addr)
		}
	}
	if len(out) == 0 || !g.permit(out) {
		return nil, false
	}
	return out, true
}

// ObservedAt is when the guard first recorded the member complete under the
// handle: its clock, after the operation finished without error, not anything a
// check or a finding says. Like Observed, it outlives the handle.
func (h Handle) ObservedAt(member string) (time.Time, bool) {
	if h.h == nil {
		return time.Time{}, false
	}
	h.h.guard.mu.Lock()
	defer h.h.guard.mu.Unlock()
	at, ok := h.h.doneAt[member]
	return at, ok
}
