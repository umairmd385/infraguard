package engine

import (
	"maps"
	"time"

	"github.com/umairmd385/infraguard/internal/authz"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/planner"
)

// Assemble builds the report of a run and the summary it states. The coverage
// threshold comes from the run's own policy. The guard adds what it used and
// the storage adds the audit head, at publication.
func Assemble(run *authz.Run, r Results, toolVersion, platform string, start, end time.Time) (findings.Report, Summary) {
	policy := run.Settings().Policy
	r.MinRatio = policy.MinConclusiveRatio
	s := Summarise(r)
	digests := run.Digests()
	maps.Copy(digests, r.InputDigests)
	return findings.Report{
		SchemaVersion: findings.SchemaVersion,
		ToolVersion:   toolVersion,
		RunID:         run.RunID(),
		Activity:      run.Activity(),
		Network:       run.Network(),
		Modules:       run.Modules(),
		NotAssessed:   planner.Unselected(run),
		Digests:       digests,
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
