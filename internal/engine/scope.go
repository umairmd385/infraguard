package engine

// Scope is what a check is expected to observe on one target. It comes from the
// supervisor's side, never from the check.
type Scope struct {
	Expected      []string // members of the approved procedure
	Untested      []string // available, and left out by the sampling policy
	Sampling      string   // the approved policy that leaves them out
	NotApplicable string   // an independently established reason
}
