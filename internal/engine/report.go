package engine

import (
	"time"

	"example.invalid/infraguard/internal/authz"
	"example.invalid/infraguard/internal/findings"
	"example.invalid/infraguard/internal/planner"
)

// Assemble builds the report of a run and the summary it states. The coverage
// threshold comes from the run's own policy. The guard adds what it used and
// the storage adds the audit head, at publication.
func Assemble(run *authz.Run, r Results, toolVersion, platform string, start, end time.Time) (findings.Report, Summary) {
	policy := run.Settings().Policy
	r.MinRatio = policy.MinConclusiveRatio
	s := Summarise(r)
	return findings.Report{
		SchemaVersion: findings.SchemaVersion,
		ToolVersion:   toolVersion,
		RunID:         run.RunID(),
		Activity:      run.Activity(),
		Network:       run.Network(),
		Modules:       run.Modules(),
		NotAssessed:   planner.Unselected(run),
		Digests:       run.Digests(),
		Policy: findings.Policy{FailOn: policy.FailOn, FailOnMinConfidence: policy.FailOnMinConfidence,
			MinConclusiveRatio: policy.MinConclusiveRatio},
		Platform:  platform,
		Start:     start.UTC(),
		End:       end.UTC(),
		Execution: s.Execution,
		Outcome:   s.Outcome,
		Coverage:  s.Coverage,
		Omitted:   r.Omitted,
		Checks:    r.Checks,
		Findings:  r.Findings,
	}, s
}
