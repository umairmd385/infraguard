//go:build linux

package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/protection"
	"github.com/umairmd385/infraguard/internal/safefile"
)

// extMagic is shared by ext2, ext3 and ext4: the qualified family.
const extMagic = 0xEF53

// Storage primitives, replaced by tests to inject failures.
var (
	statfs    = unix.Fstatfs
	flock     = unix.Flock
	writeFile = func(f *os.File, p []byte) (int, error) { return f.Write(p) }
	syncFile  = func(f *os.File) error { return f.Sync() }

	renameNoReplace = func(dirfd int, from, to string) error {
		return unix.Renameat2(dirfd, from, dirfd, to, unix.RENAME_NOREPLACE)
	}
	// unlinkAt removes the terminal-space reservation. Replaced by tests to
	// simulate a release failure: it is always best-effort (LIMITATIONS), so
	// its error is intentionally not checked by callers.
	unlinkAt = func(dirfd int, name string) error { return unix.Unlinkat(dirfd, name, 0) }
	// crash is called between publication steps so tests can kill the process.
	crash = func(string) {}
)

type limits struct{ evidence, report, disk int64 }

// Run is the storage of one run. The first persistence failure is permanent,
// cancels Context and forbids a complete report.
type Run struct {
	mu                 sync.Mutex
	id                 string
	root, dir, audit   *os.File
	ledger             *audit.Ledger
	parent, ctx        context.Context
	cancel             context.CancelCauseFunc
	err                error
	distrusted         atomic.Bool // a record was refused: only an aborted report may follow
	limits             limits
	written, evidenced int64
	count, omitted     int
	hasInput           bool // the one input is kept
	announced          bool // a digest is on record: no second publication
	published, closed  bool
	reserved           bool   // the .reserve file still holds its allocation
	key                []byte // encrypts the input and evidence; nil keeps them as they are
	confidential       bool
}

// diskUsed is everything the run has durably committed to its directory so
// far: the audit ledger (tracked by the ledger itself, not r.written),
// evidence and report bytes (r.written), and the terminal-space reservation
// while it is still held. One effective budget (r.limits.disk) spans all of
// it; nothing here may be charged against a separate, uncounted allowance.
//
// A short or partial write (M1E-H03-C) can leave bytes physically on disk
// that r.written/the ledger's own size counter never advances past, since
// the counters only advance on confirmed-successful completion. This is
// bounded, not eliminated: writeAll/syncOrFail/the ledger's write() all
// treat any such failure as permanent (r.fail / l.err), so no more evidence
// or ordinary records follow. An incomplete or aborted report may still be
// published, and is budgeted. The unaccounted remainder is that one write.
// See TestShortWriteFailureStopsAllFurtherGrowth and
// TestShortWriteLeavesOnlyOneWriteUnaccounted.
func (r *Run) diskUsed() int64 {
	used := r.written + r.ledger.Size()
	if r.reserved {
		used += reserveSize
	}
	return used
}

func writeAll(f *os.File, p []byte) error {
	n, err := writeFile(f, p)
	if err != nil || n < len(p) {
		return ErrWrite
	}
	return nil
}

func syncOrFail(f *os.File) error {
	if err := syncFile(f); err != nil {
		return ErrWrite
	}
	return nil
}

type auditFile struct{ f *os.File }

func (a auditFile) Write(p []byte) (int, error) { return writeFile(a.f, p) }
func (a auditFile) Sync() error                 { return syncFile(a.f) }

// createFile makes a new private regular file in the held directory.
func createFile(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, ErrWrite
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || unix.Fchmod(fd, 0o600) != nil {
		_ = f.Close()
		return nil, ErrWrite
	}
	return f, nil
}

// private reports whether the directory is ours with mode exactly 0700.
func private(f *os.File) bool {
	var st unix.Stat_t
	return unix.Fstat(int(f.Fd()), &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR &&
		st.Uid == uint32(os.Geteuid()) && st.Mode&0o7777 == 0o700
}

// QualifyDir says whether root can hold reports: ours, mode 0700, in a trusted
// chain, on ext2, ext3 or ext4. Missing directories are created 0700.
func QualifyDir(root string) error {
	dir, err := safefile.OpenOutputRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if !private(dir) {
		return ErrRoot
	}
	var fs unix.Statfs_t
	if statfs(int(dir.Fd()), &fs) != nil || int64(fs.Type) != extMagic {
		return ErrFilesystem
	}
	return nil
}

// Create opens the report root, qualifies it and starts a run directory with a
// durable audit ledger. Nothing may happen in a run before this succeeds.
func Create(parent context.Context, root, runID string, now func() time.Time) (_ *Run, err error) {
	if !runIDs.MatchString(runID) {
		return nil, ErrRunID
	}
	rootDir, err := safefile.OpenOutputRoot(root)
	if err != nil {
		return nil, fmt.Errorf("report directory: %w", err)
	}
	r := &Run{id: runID, root: rootDir, parent: parent,
		limits: limits{findings.MaxEvidenceTotal, findings.MaxReport, MaxDisk}}
	defer func() {
		if err != nil {
			r.release()
		}
	}()
	if !private(rootDir) {
		return nil, ErrRoot
	}
	var fs unix.Statfs_t
	if statfs(int(rootDir.Fd()), &fs) != nil || int64(fs.Type) != extMagic {
		return nil, ErrFilesystem
	}
	// One run per report directory (M2-0 P6). The lock is on the verified
	// directory itself, through the descriptor the run writes with: there is no
	// lock file to replace or leave behind. It lasts until release closes that
	// descriptor, and the kernel drops it if the process dies.
	if err := flock(int(rootDir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, ErrLock
	}
	if fs.Bavail*uint64(fs.Bsize) < MinFree {
		return nil, ErrSpace
	}
	if err := unix.Mkdirat(int(rootDir.Fd()), runID, 0o700); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil, ErrExists
		}
		return nil, ErrWrite
	}
	fd, err := unix.Openat(int(rootDir.Fd()), runID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrReplaced
	}
	r.dir = os.NewFile(uintptr(fd), dirName)
	// The umask may have removed bits from our own new directory.
	if unix.Fchmod(fd, 0o700) != nil || !private(r.dir) {
		return nil, ErrReplaced
	}

	reserve, err := createFile(r.dir, reserveName)
	if err != nil {
		return nil, err
	}
	allocErr := unix.Fallocate(int(reserve.Fd()), 0, 0, reserveSize)
	_ = reserve.Close()
	if allocErr != nil {
		return nil, ErrSpace
	}
	r.reserved = true
	if r.audit, err = createFile(r.dir, auditName); err != nil {
		return nil, err
	}
	if r.ledger, err = audit.New(auditFile{r.audit}, runID, os.Geteuid(), now); err != nil {
		return nil, ErrWrite
	}
	if err := syncOrFail(r.dir); err != nil {
		return nil, err
	}
	if err := syncOrFail(r.root); err != nil {
		return nil, err
	}
	r.ctx, r.cancel = context.WithCancelCause(parent)
	crash("created")
	return r, nil
}

func (r *Run) release() {
	clear(r.key)
	if r.ledger != nil {
		r.ledger.Close()
	}
	for _, f := range []*os.File{r.audit, r.dir, r.root} {
		if f != nil {
			_ = f.Close()
		}
	}
}

// Context ends on the first persistence failure or with the parent. Work that
// must not happen without a record derives from it (M1-C).
func (r *Run) Context() context.Context { return r.ctx }

// Err is the first persistence failure.
func (r *Run) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// OmittedEvidence returns the count of evidence items omitted due to limits.
func (r *Run) OmittedEvidence() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.omitted
}

func (r *Run) fail(err error) error {
	if r.err == nil {
		r.err = err
		r.cancel(err)
	}
	return err
}

// Distrust says that something which had to be on record is not. The storage
// stays usable for an aborted report, but ordinary records and evidence are
// refused, work derived from Context is cancelled and no other report can be
// published. It takes no lock, so that a publication under way sees it before
// its commit point.
func (r *Run) Distrust(cause error) {
	r.distrusted.Store(true)
	r.cancel(cause)
}

// append records an event; a refused record distrusts the run, any other
// failure stops it. The caller holds the lock. audit.MaxLine is a conservative bound on
// one encoded record: using it here, before the write, keeps every audit
// append inside the same aggregate disk budget that AddEvidence and Publish
// already enforce for their own writes, rather than only catching an
// overrun once the ledger package's own (separate, per-ledger-file) limit is
// hit.
func (r *Run) append(typ string, data map[string]string) error {
	if r.diskUsed()+audit.MaxLine > r.limits.disk {
		return r.fail(ErrBudget)
	}
	err := r.ledger.Append(typ, data)
	if err == nil {
		return nil
	}
	if errors.Is(err, audit.ErrRecord) {
		r.Distrust(err) // under the lock: nothing is accepted in between
		return err
	}
	if errors.Is(err, audit.ErrFull) {
		return r.fail(err)
	}
	return r.fail(ErrWrite)
}

// Audit durably records an ordinary operational event. It fails closed once
// the run has suffered a permanent persistence failure or been cancelled: a
// successful call here must never be read as permission to continue a run
// that has already stopped. Terminal failure evidence is recorded separately
// by Publish, never through this method.
func (r *Run) Audit(typ string, data map[string]string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.closed:
		return ErrClosed
	case r.published:
		return ErrPublished
	case typ == "report-publishing" || typ == "run-end" || typ == "evidence" || typ == "input":
		return audit.ErrRecord // written only by this package
	case typ == "cancellation":
		// The one ordinary type allowed to describe why the run stopped,
		// even after it has: this is the controlled terminal failure
		// recording the fail-closed guard below must not also block, or a
		// cancelled run could never durably record its own cancellation.
	case r.err != nil:
		return r.err
	case r.ctx.Err() != nil:
		return context.Cause(r.ctx)
	}
	return r.append(typ, data)
}

// accepting says why the run takes no more files, or nil. The caller holds the
// lock.
func (r *Run) accepting() error {
	switch {
	case r.closed:
		return ErrClosed
	case r.published:
		return ErrPublished
	case r.err != nil:
		return r.err
	case r.ctx.Err() != nil:
		// Cancel() cancels r.ctx without necessarily setting r.err (that
		// is reserved for a permanent persistence failure, via fail());
		// an already-cancelled run must not accept ordinary evidence
		// writes either, the same as Audit already refuses them (M1E-R2-H03).
		return context.Cause(r.ctx)
	}
	return nil
}

// persist makes a new file durable within the disk budget and charges it. Any
// failure is permanent. The caller holds the lock.
func (r *Run) persist(name string, body []byte) error {
	size := int64(len(body))
	if r.diskUsed()+size+audit.MaxLine > r.limits.disk {
		return r.fail(ErrBudget)
	}
	f, err := createFile(r.dir, name)
	if err != nil {
		return r.fail(err)
	}
	err = writeAll(f, body)
	if err == nil {
		err = syncOrFail(f)
	}
	_ = f.Close()
	if err == nil {
		err = syncOrFail(r.dir)
	}
	if err != nil {
		return r.fail(err)
	}
	r.written += size
	return nil
}

// Seal makes the run encrypt its input and evidence with key. It must be asked
// before either is stored.
func (r *Run) Seal(key []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.accepting(); err != nil {
		return err
	}
	if len(key) != 32 || r.key != nil || r.hasInput || r.count != 0 {
		return ErrSeal
	}
	r.key = slices.Clone(key)
	return nil
}

// SealConfidential also protects the report and the contents of audit events.
func (r *Run) SealConfidential(key []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.accepting(); err != nil {
		return err
	}
	if len(key) != 32 || r.key != nil || r.hasInput || r.count != 0 {
		return r.fail(ErrSeal)
	}
	if err := r.ledger.Confidential(key); err != nil {
		return r.fail(ErrSeal)
	}
	r.key = slices.Clone(key)
	r.confidential = true
	return nil
}

// keep persists one raw file, sealed when the run has a key, and returns what
// the ledger records about it. The digest is of the bytes on disk, so that a run
// verifies without the key.
func (r *Run) keep(name string, body []byte) (map[string]string, error) {
	data := map[string]string{}
	if r.key != nil {
		sealed, err := protection.SealStored(r.key, r.id, name, body)
		if err != nil {
			return nil, r.fail(ErrWrite)
		}
		name, body = name+sealedSuffix, sealed
		data["key_id"] = protection.KeyID(r.key)
	}
	if err := r.persist(name, body); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	data["file"], data["sha256"] = name, hex.EncodeToString(sum[:])
	return data, nil
}

// AddInput keeps the exact bytes of the snapshot the run evaluates and records
// their digest. A run has at most one. They are not redacted, and are encrypted
// only if the run was given a key.
func (r *Run) AddInput(raw []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.accepting(); err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxInput || r.hasInput {
		return ErrInput
	}
	data, err := r.keep(inputName, raw)
	if err != nil {
		return err
	}
	r.hasInput = true
	if r.key != nil {
		// What the report names; checked against the content on decryption.
		sum := sha256.Sum256(raw)
		data["plain_sha256"] = hex.EncodeToString(sum[:])
	}
	return r.append("input", data)
}

// AddEvidence persists one observation and records its digest.
func (r *Run) AddEvidence(e findings.Evidence) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.accepting(); err != nil {
		return err
	}
	if err := e.Verify(); err != nil {
		return err
	}
	body, err := json.Marshal(e)
	if err != nil {
		return findings.ErrEvidence
	}
	size := int64(len(body))
	if r.evidenced+size > r.limits.evidence || r.count >= maxEvidence {
		// Saturating, not wrapping: once the limit is reached, every
		// further call keeps incrementing this with no other bound, so
		// an overflow back to a negative or small count must never
		// silently make rep.Omitted.Evidence < r.omitted's report
		// -consistency check in Publish pass when it should not (M1E-R2-M02).
		if r.omitted < math.MaxInt {
			r.omitted++
		}
		return ErrEvidenceLimit
	}
	name := fmt.Sprintf("evidence-%06d.json", r.count+1)
	data, err := r.keep(name, body)
	if err != nil {
		return err
	}
	r.count++
	r.evidenced += size
	return r.append("evidence", data)
}

// scrub redacts the report's free text. Findings and evidence were redacted
// when they were built.
func scrub(rep findings.Report) findings.Report {
	clean := func(s string) string { return output.Redact(output.Clean(s)) }
	rep.ToolVersion, rep.Resolver = clean(rep.ToolVersion), clean(rep.Resolver)
	rep.TrustStore, rep.Platform = clean(rep.TrustStore), clean(rep.Platform)
	checks := append([]findings.Check(nil), rep.Checks...)
	for i := range checks {
		checks[i].Reason, checks[i].Target = clean(checks[i].Reason), clean(checks[i].Target)
	}
	rep.Checks = checks
	return rep
}

// summary replaces a report too large to publish with an honest, smaller one.
func summary(rep findings.Report) findings.Report {
	if rep.Omitted.Findings > math.MaxInt-len(rep.Findings) {
		rep.Omitted.Findings = math.MaxInt
	} else {
		rep.Omitted.Findings += len(rep.Findings)
	}
	if len(rep.Findings) > 0 || rep.Omitted.Findings > 0 {
		rep.Outcome = "findings"
	} else {
		rep.Outcome = "undetermined"
	}
	if rep.Execution == "complete" {
		rep.Execution = "incomplete"
	}
	rep.Checks, rep.Findings = nil, nil
	rep.Coverage = findings.Coverage{Status: "insufficient"}
	return rep
}

// sameEntry checks that name in parent still refers to the held file.
func sameEntry(parent *os.File, name string, held *os.File, links uint64) bool {
	var a, b unix.Stat_t
	return unix.Fstatat(int(parent.Fd()), name, &a, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		unix.Fstat(int(held.Fd()), &b) == nil && a.Ino == b.Ino && a.Dev == b.Dev &&
		(links == 0 || uint64(b.Nlink) == links)
}

// Publish writes the report so that it counts only once everything about it is
// durable, and returns its digest.
func (r *Run) Publish(rep findings.Report) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.closed:
		return "", ErrClosed
	case r.published || r.announced:
		return "", ErrPublished
	case r.ledger.Err() != nil:
		return "", ErrWrite
	case rep.Execution != "aborted" && (r.err != nil || r.parent.Err() != nil || r.distrusted.Load()):
		return "", ErrNotComplete
	case rep.RunID != r.id || rep.Omitted.Evidence < r.omitted:
		return "", findings.ErrReport
	}
	rep = scrub(rep)
	seq, head := r.ledger.Head()
	rep.AuditHead = findings.AuditHead{Seq: seq, Hash: head}
	if err := rep.Validate(); err != nil {
		return "", err
	}
	// Standalone evidence (r.evidenced, persisted as separate files) and
	// evidence embedded in findings share one approved 32 MiB-per-run
	// ceiling (RESOURCE-LIMITS); each has its own independent budget
	// upstream (AddEvidence, Collector.Add), but only here are both visible
	// together, so the aggregate is enforced at this single choke point.
	embedded := int64(0)
	for _, f := range rep.Findings {
		embedded += int64(f.EvidenceSize())
	}
	if r.evidenced+embedded > findings.MaxEvidenceTotal {
		return "", findings.ErrReport
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return "", findings.ErrReport
	}
	if int64(len(body)) > r.limits.report {
		rep = summary(rep)
		if err := rep.Validate(); err != nil {
			return "", err
		}
		if body, err = json.Marshal(rep); err != nil || int64(len(body)) > r.limits.report {
			return "", findings.ErrReport
		}
	}
	// Never write what the reader would refuse: Decode applies bounds that
	// Validate does not, and Inspect uses Decode.
	if _, err := findings.Decode(body); err != nil {
		return "", findings.ErrReport
	}
	reportFile := reportName
	if r.confidential {
		sealed, err := protection.SealStored(r.key, r.id, reportName, body)
		clear(body)
		if err != nil {
			return "", r.fail(ErrSeal)
		}
		body, reportFile = sealed, sealedReportName
	}
	// Reserve budget for the report body and the two trailing audit appends
	// ("report-publishing" and "run-end"). Only release .reserve when the
	// budget can be met after reclaiming it; if releasing .reserve fails, it
	// stays charged and we refuse before creating report.json.partial.
	need := int64(len(body)) + 2*audit.MaxLine
	projected := r.diskUsed()
	if r.reserved {
		projected -= reserveSize
	}
	if projected+need > r.limits.disk {
		return "", r.fail(ErrBudget)
	}
	if !sameEntry(r.root, r.id, r.dir, 0) || !sameEntry(r.dir, auditName, r.audit, 1) {
		return "", r.fail(ErrReplaced)
	}
	// Free the reserved space for the final writes. Accounting (r.reserved)
	// is only cleared once removal is confirmed, successful or the file was
	// already gone; an uncertain failure keeps the allocation charged
	// against the budget, since it may still occupy the disk.
	if r.reserved {
		if err := unlinkAt(int(r.dir.Fd()), reserveName); err == nil || errors.Is(err, unix.ENOENT) {
			r.reserved = false
		}
	}
	if r.diskUsed()+need > r.limits.disk {
		return "", r.fail(ErrBudget)
	}

	f, err := createFile(r.dir, partialName)
	if err != nil {
		return "", r.fail(err)
	}
	defer func() { _ = f.Close() }()
	charged := false
	// From here the partial file is ours to remove if publication fails.
	abandon := func(cause error) (string, error) {
		if err := unix.Unlinkat(int(r.dir.Fd()), partialName, 0); (err == nil || errors.Is(err, unix.ENOENT)) && charged {
			r.written -= int64(len(body))
			charged = false
		}
		return "", r.fail(cause)
	}
	half := len(body) / 2
	if err := writeAll(f, body[:half]); err != nil {
		return abandon(err)
	}
	crash("partial-half")
	if err := writeAll(f, body[half:]); err != nil {
		return abandon(err)
	}
	if err := syncOrFail(f); err != nil {
		return abandon(err)
	}
	crash("partial-synced")
	// Charged now, not only once Publish fully succeeds: the report's bytes
	// are already durably on disk as the partial file, so every budget
	// check from here on (the two trailing audit appends included) must
	// see them. If abandon removes the partial file afterward, it also
	// uncharges r.written so a subsequent aborted publication sees true
	// accounting (M1E-H03).
	r.written += int64(len(body))
	charged = true
	crash("written-charged")

	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	// Commit point: once report-publishing is durably appended, the run is
	// announced and cancellation afterward cannot retract it. Only an aborted
	// report may cross this point if the run failed or was cancelled
	// while serialization, writing or syncing the partial file was under way.
	if rep.Execution != "aborted" {
		if r.err != nil {
			return abandon(r.err)
		}
		if r.parent.Err() != nil || r.distrusted.Load() {
			// Refused, not failed: the partial file goes and its bytes are no longer
			// charged, so that an aborted report is accounted for as it is.
			return abandon(ErrNotComplete)
		}
	}
	// A cancellation from here on does not retract the report.
	crash("cutoff")
	if err := r.append("report-publishing", map[string]string{"sha256": digest}); err != nil {
		return abandon(err)
	}
	r.announced = true
	crash("announced")
	if renameNoReplace(int(r.dir.Fd()), partialName, reportFile) != nil {
		return abandon(ErrWrite)
	}
	crash("renamed")
	// If this or the end record fails, report.json exists but does not count.
	if err := syncOrFail(r.dir); err != nil {
		return "", r.fail(err)
	}
	crash("directory-synced")
	if err := r.append("run-end", map[string]string{"execution": rep.Execution, "sha256": digest}); err != nil {
		return "", err
	}
	crash("ended")
	r.published = true
	return digest, nil
}

// Close releases the run, removing only its own temporaries. A run closed
// without publishing stays incomplete.
func (r *Run) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	_ = unlinkAt(int(r.dir.Fd()), reserveName)
	r.cancel(ErrClosed)
	r.release()
	return nil
}

// Inspect says what a run directory can be shown to contain. Anything short of
// a fully verified publication is incomplete.
func Inspect(root, runID string) (Result, error) {
	return InspectWithKey(root, runID, nil)
}

// InspectWithKey verifies a run, decrypting a confidential report in memory.
func InspectWithKey(root, runID string, key []byte) (Result, error) {
	return InspectWithKeys(root, runID, key)
}

// InspectWithKeys selects the envelope's key from explicitly supplied keys.
func InspectWithKeys(root, runID string, keys ...[]byte) (Result, error) {
	if !runIDs.MatchString(runID) {
		return Result{}, ErrRunID
	}
	base, err := safefile.Absolute(root)
	if err != nil {
		return Result{}, err
	}
	dir := base + "/" + runID
	// Held once and used for every read below (report, ledger, every
	// evidence file): two independent safefile.Read calls each re-walk and
	// re-verify from "/" on their own, so they give no guarantee of seeing
	// the same directory instance if it were replaced in between. One
	// OpenDir plus ReadAt against it does (M1E-M03).
	dirfd, err := safefile.OpenDir(dir)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = unix.Close(dirfd) }()
	no := func(reason string) (Result, error) { return Result{Reason: reason}, nil }
	body, err := safefile.ReadAt(dirfd, reportName, findings.MaxReport)
	sealed := false
	if err != nil {
		body, err = safefile.ReadAt(dirfd, sealedReportName, findings.MaxReport+protection.StoredOverhead)
		if err != nil {
			return no("no readable report")
		}
		sealed = true
	}
	ledger, err := safefile.ReadAt(dirfd, auditName, audit.MaxSize)
	if err != nil {
		return no("no readable audit ledger")
	}
	log, err := audit.Verify(bytes.NewReader(ledger))
	if err != nil {
		return no("audit ledger fails verification")
	}
	// A confidential ledger cannot authenticate a plaintext report. Refuse
	// conflicting report names even if the plaintext file otherwise verifies.
	var other unix.Stat_t
	otherName := sealedReportName
	if sealed {
		otherName = reportName
	}
	if err := unix.Fstatat(dirfd, otherName, &other, unix.AT_SYMLINK_NOFOLLOW); err == nil || !errors.Is(err, unix.ENOENT) {
		return no("conflicting or unreadable report files")
	}
	if log.SealedEvents && !sealed {
		return no("confidential audit requires an encrypted report")
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	if !log.Ended || log.Published != digest || log.RunID != runID {
		return no("audit ledger does not record the end of this publication")
	}
	plain := body
	if sealed {
		key, keyErr := protection.SelectStoredKey(body, keys...)
		if keyErr != nil {
			return no("confidential report requires the correct key")
		}
		plain, err = protection.OpenStored(key, runID, reportName, body)
		if err != nil {
			return no("confidential report requires the correct key")
		}
		defer clear(plain)
		if audit.VerifyConfidential(ledger, key, runID) != nil {
			return no("confidential audit events do not authenticate")
		}
	}
	rep, err := findings.Decode(plain)
	if err != nil {
		return no("report is invalid or of an unsupported version")
	}
	if log.Execution != rep.Execution {
		return no("audit ledger's terminal execution state disagrees with the report")
	}
	head := rep.AuditHead
	if rep.RunID != runID || head.Seq < 1 || head.Seq > len(log.Hashes) || log.Hashes[head.Seq-1] != head.Hash {
		return no("report does not belong to this audit ledger")
	}
	// AuditHead must be exactly the record immediately preceding this
	// report's own publication announcement, not merely some earlier valid
	// position in the chain: Publish captures it under the run's lock right
	// before appending report-publishing, so legitimately it is always
	// PublishedAt-1. Enforcing that here makes the binding exact rather
	// than implicit (M1E-H04).
	if head.Seq != log.PublishedAt-1 {
		return no("report's audit head is not the record immediately preceding its own publication")
	}
	if !filesIntact(dirfd, ledger, rep.Digests["snapshot"]) {
		return no("an evidence or input file is missing or altered")
	}
	return Result{Published: true, Digest: digest, Report: &rep, ReportRaw: body, LedgerRaw: ledger}, nil
}

// filesIntact checks every file the verified ledger recorded, against
// the same held directory descriptor the report and ledger were read from.
// A kept input must also be the snapshot the report names, if it names one.
func filesIntact(dirfd int, ledger []byte, snapshot string) bool {
	hasInput := false
	br := bufio.NewReader(bytes.NewReader(ledger))
	for {
		line, err := br.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return true
		}
		var r struct {
			Type string            `json:"type"`
			Data map[string]string `json:"data"`
		}
		if err != nil || json.Unmarshal(line, &r) != nil {
			return false
		}
		name, max := r.Data["file"], int64(2*findings.MaxEvidence)
		plain, sealed := strings.CutSuffix(name, sealedSuffix)
		digest := r.Data["sha256"] // of the content, as the report names it
		if sealed {
			digest, max = r.Data["plain_sha256"], max+protection.StoredOverhead
		}
		switch r.Type {
		case "evidence":
			var n int
			if _, err := fmt.Sscanf(plain, "evidence-%06d.json", &n); err != nil || plain != fmt.Sprintf("evidence-%06d.json", n) {
				return false
			}
		case "input":
			if hasInput || plain != inputName || snapshot != "" && snapshot != digest {
				return false
			}
			hasInput, max = true, maxInput+protection.StoredOverhead
		default:
			continue
		}
		body, err := safefile.ReadAt(dirfd, name, max)
		if err != nil {
			return false
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != r.Data["sha256"] {
			return false
		}
	}
}
