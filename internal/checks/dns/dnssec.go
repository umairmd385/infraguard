package dns

import (
	"context"
	"errors"
	"fmt"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
)

const dnssecID = "dns.dnssec"

// DNSSEC observes DNSKEY and DS records without performing local cryptographic
// validation or trusting the resolver's AD bit.
type DNSSEC struct{ q Querier }

// NewDNSSEC constructs the dns.dnssec check.
func NewDNSSEC(q Querier) DNSSEC { return DNSSEC{q: q} }

func (DNSSEC) Version() string { return version }

func (DNSSEC) Operations(target string) []string {
	return []string{"dns:" + target + ":DNSKEY", "dns:" + target + ":DS"}
}

func (c DNSSEC) Run(ctx context.Context, h netguard.Handle, target string) (engine.Result, error) {
	if c.q == nil {
		return engine.Result{}, errors.New("dns resolver unavailable")
	}
	dnskey, err := c.q.Query(ctx, h, target, "DNSKEY")
	if err != nil {
		return engine.Result{}, err
	}
	ds, err := c.q.Query(ctx, h, target, "DS")
	if err != nil {
		return engine.Result{}, err
	}
	if (dnskey.Outcome == "answer" && ds.Outcome == "nxdomain") ||
		(ds.Outcome == "answer" && dnskey.Outcome == "nxdomain") {
		return engine.Result{}, fmt.Errorf("%w: conflicting DNSKEY (%s) and DS (%s) outcomes",
			netguard.ErrDNS, dnskey.Outcome, ds.Outcome)
	}
	obs := observed("dns:"+target+":DNSKEY", "dns:"+target+":DS")

	evKey, err := dnsEvidence(target, "DNSKEY", fmt.Sprintf("outcome=%s count=%d", dnskey.Outcome, len(dnskey.Records)))
	if err != nil {
		return engine.Result{}, err
	}
	evDS, err := dnsEvidence(target, "DS", fmt.Sprintf("outcome=%s count=%d", ds.Outcome, len(ds.Records)))
	if err != nil {
		return engine.Result{}, err
	}

	hasKey := dnskey.Outcome == "answer" && len(dnskey.Records) > 0
	hasDS := ds.Outcome == "answer" && len(ds.Records) > 0

	switch {
	case !hasKey && !hasDS:
		f, err := makeFinding(dnssecID, target, "dnssec-records-absent", "info", "medium",
			"No DNSSEC records observed",
			"Neither DNSKEY nor DS records were observed at this name.",
			"Confirm whether DNSSEC signing is expected for this domain.",
			"Enable DNSSEC signing and publish a matching DS record at the parent zone if DNSSEC is desired.",
			evKey, evDS)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil

	case hasKey && !hasDS:
		f, err := makeFinding(dnssecID, target, "dnskey-without-observed-ds", "low", "medium",
			"DNSKEY present without observed DS record",
			"A DNSKEY record is published at this name without a corresponding DS record observed from the resolver, so validating resolvers cannot establish a chain of trust.",
			"Verify parent-zone DS delegation for this zone.",
			"Publish the zone's DS record at the parent registrar/zone if DNSSEC validation is intended.",
			evKey, evDS)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil

	case !hasKey && hasDS:
		f, err := makeFinding(dnssecID, target, "ds-without-observed-dnskey", "medium", "medium",
			"DS record present without observed DNSKEY",
			"A DS record was observed without a matching DNSKEY record at this name, which can cause DNSSEC-validating resolvers to reject queries.",
			"Verify DNSKEY publication and parent DS delegation.",
			"Publish the matching DNSKEY records in the zone or remove stale DS records from the parent.",
			evKey, evDS)
		if err != nil {
			return engine.Result{}, err
		}
		return finish(obs, []findings.Finding{f}), nil

	default:
		// Both DNSKEY and DS are present; InfraGuard does not validate signatures
		// locally and never treats the resolver's AD bit as proof.
		return engine.Result{
			State:        findings.Unknown,
			Reason:       "records_present_not_validated",
			Observations: obs,
		}, nil
	}
}
