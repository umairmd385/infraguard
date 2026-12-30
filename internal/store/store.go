// Package store owns a run's directory: audit ledger, evidence and report
// publication (ADR-0007). Errors never contain paths.
package store

import (
	"errors"
	"regexp"

	"github.com/umairmd385/infraguard/internal/findings"
)

// Limits of RESOURCE-LIMITS.
const (
	MaxDisk = 512 << 20
	MinFree = 600 << 20
)

const (
	reserveSize = 1 << 20
	maxEvidence = 8192 // evidence files per run
	maxInput    = 16 << 20

	auditName        = "audit.jsonl"
	reportName       = "report.json"
	sealedReportName = reportName + ".enc"
	partialName      = "report.json.partial"
	reserveName      = ".reserve"
	inputName        = "input-snapshot.json"
	dirName          = "run-directory"
	// sealedSuffix marks a file encrypted with the run's key.
	sealedSuffix = ".enc"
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
	ErrInput         = errors.New("the run's input is empty, too large or already kept")
	ErrNotComplete   = errors.New("a failed or cancelled run cannot publish a complete report")
	ErrPublished     = errors.New("report already published")
	ErrClosed        = errors.New("run storage is closed")
	ErrLocked        = errors.New("another run is using this report directory")
	ErrLock          = errors.New("the report directory cannot be locked")
	ErrSeal          = errors.New("encryption needs a 32-byte key before anything is stored")
)

var runIDs = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Result is what a run directory can be shown to contain. Publication
// completeness and assessment completeness are distinct concepts: a run can
// be fully, verifiably published while describing an aborted or incomplete
// assessment. Use Succeeded, not Published, to ask whether the assessment
// itself ran to completion.
type Result struct {
	// Published: a report was published, matches the audit ledger, and every
	// recorded evidence file and input is intact. It says nothing about the run's
	// success or whether the assessment it describes completed.
	Published bool
	Reason    string // why not
	Digest    string
	Report    *findings.Report
	ReportRaw []byte `json:"-"`
	LedgerRaw []byte `json:"-"`
}

// Succeeded is true only for a verified, published report whose assessment
// execution itself completed (Report.Execution == "complete"). A verified
// published report of an aborted or incomplete run is Published but not
// Succeeded.
func (r Result) Succeeded() bool {
	return r.Published && r.Report != nil && r.Report.Execution == "complete"
}
