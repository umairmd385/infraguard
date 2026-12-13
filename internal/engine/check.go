package engine

import (
	"context"

	"example.invalid/infraguard/internal/findings"
	"example.invalid/infraguard/internal/netguard"
)

// Check is one kind of check. None ships before M2 (D-1).
type Check interface {
	Version() string
	// Operations are what its handle must permit for a target.
	Operations(target string) []string
	// Run must return when ctx ends. The handle is released afterwards.
	Run(ctx context.Context, h netguard.Handle, target string) (Result, error)
}

// Result is how a check ended. Only PASS, FAIL, WARNING, UNKNOWN and a listed
// NOT_APPLICABLE may be claimed; FAIL and WARNING need findings.
type Result struct {
	State    findings.State
	Reason   string
	Findings []findings.Finding
	// Observations says what became of each member of the expected scope.
	Observations []findings.Observation
	// Support names, for a finding by its fingerprint, the members whose guard
	// evidence the check says the finding rests on. It is a claim about which
	// evidence applies; the guard says when that evidence was established.
	Support map[string][]string
}
