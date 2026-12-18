package engine

import (
	"context"

	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/netguard"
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
}
