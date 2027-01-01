# Controlled pilot plan

Do not start the pilot until the applicable qualification and independent
security gates pass and the owner authorizes the pilot. This plan has not been
executed.

1. Assign a pilot owner, security reviewer and incident contact. Record the
   candidate identity, approved targets, data classification, limits,
   credential expiry and rollback owner.
2. Start with synthetic offline fixtures. Compare expected findings, unknowns,
   policy outcomes and report rendering. Review false positives and missed
   findings against independently prepared ground truth.
3. With separate authorization, use read-only non-production targets. Confirm
   independent confinement and private evidence storage. Exercise confidential
   export and historical recovery with disposable pilot keys.
4. Record elapsed time, peak resource use, cancellation behavior, partial
   coverage, operational failures and evidence retention. Review installation,
   upgrade, rollback and remediation guidance with operators.
5. Review all discrepancies and document a signed owner decision against the
   [acceptance matrix](PHASE-18A-ACCEPTANCE.md). Preserve evidence and open
   follow-up issues. Extend or stop the pilot if acceptance is inconclusive.

Stop immediately on unauthorized traffic, scope or credential bypass, exposed
secrets, evidence loss or corruption, confidentiality failure, or a successful
completion that conceals incomplete coverage. Stop on unexpected resource use
or unavailable controls. Isolate the affected job, preserve protected evidence
and notify the security contact. Resume only after investigation and explicit
owner approval.
