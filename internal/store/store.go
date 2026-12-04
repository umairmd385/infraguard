// Package store owns a run's directory: audit ledger, evidence and report
// publication (ADR-0007). Errors never contain paths.
package store

import (
	"errors"
	"regexp"

	"example.invalid/infraguard/internal/findings"
)

// Limits of RESOURCE-LIMITS.
const (
	MaxDisk = 512 << 20
	MinFree = 600 << 20
)

const (
	reserveSize = 1 << 20
	maxEvidence = 8192 // evidence files per run

	auditName   = "audit.jsonl"
	reportName  = "report.json"
	partialName = "report.json.partial"
	reserveName = ".reserve"
	dirName     = "run-directory"
)

// Errors.
var (
	ErrUnsupported   = errors.New("secure storage is unavailable on this platform")
	ErrRunID         = errors.New("run identifier is not 32 hexadecimal characters")
	ErrRoot          = errors.New("report directory must be owned by the current user with mode 0700")
	ErrFilesystem    = errors.New("report directory is on a filesystem that is not qualified")
	ErrSpace         = errors.New("not enough free disk space to start")
	ErrExists        = errors.New("a run directory with this identifier already exists")
	ErrReplaced      = errors.New("run directory or audit file was replaced")
	ErrWrite         = errors.New("storage write failed")
	ErrBudget        = errors.New("run disk budget exceeded")
	ErrEvidenceLimit = errors.New("evidence limit reached; the item is counted as omitted")
	ErrNotComplete   = errors.New("a failed or cancelled run cannot publish a complete report")
	ErrPublished     = errors.New("report already published")
	ErrClosed        = errors.New("run storage is closed")
)

var runIDs = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Result is what a run directory can be shown to contain.
type Result struct {
	// Complete: a report was published, matches the audit ledger, and every
	// recorded evidence file is intact. It says nothing about the run's success.
	Complete bool
	Reason   string // why not
	Digest   string
	Report   *findings.Report
}

// Succeeded is true only for a verified report of a complete execution.
func (r Result) Succeeded() bool {
	return r.Complete && r.Report != nil && r.Report.Execution == "complete"
}
