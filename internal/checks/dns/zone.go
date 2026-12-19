package dns

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const zoneID = "dns.zone"

// Zone inspects NS and SOA records directly at the target name.
type Zone struct{ q Querier }

// NewZone constructs the dns.zone check.
func NewZone(q Querier) Zone { return Zone{q: q} }

func (Zone) Version() string { return version }

func (Zone) Operations(target string) []string {
	return []string{"dns:" + target + ":NS", "dns:" + target + ":SOA"}
}

func (c Zone) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	ns, err := c.q.Query(ctx, h, target, "NS")
	if err != nil {
		return engine.Result{}, err
	}
	soa, err := c.q.Query(ctx, h, target, "SOA")
	if err != nil {
		return engine.Result{}, err
	}
	if (ns.Outcome == "answer" && soa.Outcome == "nxdomain") ||
		(soa.Outcome == "answer" && ns.Outcome == "nxdomain") {
		return engine.Result{}, fmt.Errorf("%w: conflicting NS (%s) and SOA (%s) outcomes",
			netguard.ErrDNS, ns.Outcome, soa.Outcome)
	}
	if (ns.Outcome == "nodata" || ns.Outcome == "nxdomain") && (soa.Outcome == "nodata" || soa.Outcome == "nxdomain") {
		// No NS or SOA at this name; never asserts the name is not an apex.
		return engine.Result{State: findings.NotApplicable, Reason: "no_zone_data_at_name"}, nil
	}
	if ns.Outcome != "answer" && soa.Outcome != "answer" {
		return engine.Result{
			State:        findings.Unknown,
			Reason:       "cname_at_name",
			Observations: observed("dns:"+target+":NS", "dns:"+target+":SOA"),
		}, nil
	}
	obs := observed("dns:"+target+":NS", "dns:"+target+":SOA")
	var found []findings.Finding

	if ns.Outcome == "answer" {
		var servers []string
		for _, r := range ns.Records {
			s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Value), "."))
			if s == "" {
				return engine.Result{}, fmt.Errorf("%w: empty NS target", netguard.ErrDNS)
			}
			if !slices.Contains(servers, s) {
				servers = append(servers, s)
			}
		}
		if len(servers) == 1 {
			ev, err := dnsEvidence(target, "NS", servers[0])
			if err != nil {
				return engine.Result{}, err
			}
			f, err := makeFinding(zoneID, target, "single-nameserver", "low", "high",
				"Zone publishes a single nameserver",
				"Relying on a single NS record leaves DNS resolution without nameserver redundancy.",
				"Check NS delegation at the parent and authoritative zone.",
				"Configure at least two geographically or network-diverse authoritative nameservers.",
				ev)
			if err != nil {
				return engine.Result{}, err
			}
			found = append(found, f)
		}
	}

	if soa.Outcome == "answer" {
		if len(soa.Records) != 1 {
			return engine.Result{}, fmt.Errorf("%w: expected 1 SOA record, got %d", netguard.ErrDNS, len(soa.Records))
		}
		timers, issue, err := parseSOATimers(soa.Records[0].Value)
		if err != nil {
			return engine.Result{}, err
		}
		if issue != "" {
			ev, err := dnsEvidence(target, "SOA", fmt.Sprintf("refresh=%d retry=%d expire=%d minimum=%d",
				timers.refresh, timers.retry, timers.expire, timers.minimum))
			if err != nil {
				return engine.Result{}, err
			}
			f, err := makeFinding(zoneID, target, "soa-timers", "info", "medium",
				"SOA timers outside recommended bounds",
				"SOA timer values ("+issue+") may cause slow recovery or excessive negative caching.",
				"Inspect the zone SOA record against RFC 1912 and RFC 2308 guidance.",
				"Tune SOA refresh, retry, expire, and minimum TTL timers to standard operational ranges.",
				ev)
			if err != nil {
				return engine.Result{}, err
			}
			found = append(found, f)
		}
	}

	return finish(obs, found), nil
}

type soaTimers struct {
	refresh, retry, expire, minimum uint64
}

func parseSOATimers(raw string) (soaTimers, string, error) {
	fields := strings.Fields(raw)
	if len(fields) != 7 {
		return soaTimers{}, "", fmt.Errorf("%w: malformed SOA record", netguard.ErrDNS)
	}
	var vals [5]uint64
	for i := range 5 {
		v, err := strconv.ParseUint(fields[2+i], 10, 32)
		if err != nil {
			return soaTimers{}, "", fmt.Errorf("%w: invalid SOA integer", netguard.ErrDNS)
		}
		vals[i] = v
	}
	t := soaTimers{refresh: vals[1], retry: vals[2], expire: vals[3], minimum: vals[4]}
	var problems []string
	if t.refresh < 300 || t.refresh > 604800 {
		problems = append(problems, "refresh")
	}
	if t.retry == 0 || t.retry >= t.refresh {
		problems = append(problems, "retry>=refresh")
	}
	if t.expire <= t.refresh+t.retry || t.expire < 86400 {
		problems = append(problems, "expire")
	}
	if t.minimum > 86400 {
		problems = append(problems, "minimum")
	}
	return t, strings.Join(problems, ","), nil
}
