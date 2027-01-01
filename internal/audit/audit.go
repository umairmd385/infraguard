// Package audit is the per-run, hash-chained JSON-lines ledger of
// FINDINGS-SCHEMA. The chain detects partial edits. It does not stop someone who
// can write the file from rewriting all of it (LIMITATIONS).
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/protection"
)

// Limits. MaxSize is from RESOURCE-LIMITS.
const (
	MaxSize   = 64 << 20
	MaxLine   = 16 << 10
	maxValue  = 1 << 10
	maxFields = 12
	reserved  = 64 << 10
)

// Errors.
var (
	ErrRecord   = errors.New("audit record refused")
	ErrFull     = errors.New("audit ledger is full")
	ErrTampered = errors.New("audit ledger fails verification")
)

var (
	types = []string{"run-start", "authorization", "handle", "blocked", "query", "connection",
		"control_proof", "subprocess", "exception", "cancellation", "evidence", "input", "error", "report-publishing", "run-end"}
	// These may use the reserved space.
	terminal = []string{"cancellation", "report-publishing", "run-end"}
	// executionStates mirrors findings.Report's Execution vocabulary
	// (complete, incomplete, aborted): the audit package does not import
	// findings, to keep the ledger's own dependency graph minimal, but a
	// run-end record's "execution" value must still be one of them.
	executionStates = []string{"complete", "incomplete", "aborted"}
	key             = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	runIDs          = regexp.MustCompile(`^[0-9a-f]{32}$`)
	genesis         = strings.Repeat("0", 64)
)

type record struct {
	Seq  int               `json:"seq"`
	Time string            `json:"time"`
	Type string            `json:"type"`
	Data map[string]string `json:"data"`
	Prev string            `json:"prev"`
	Hash string            `json:"hash"`
}

// encode is canonical: fixed field order and sorted map keys.
func encode(r record) []byte {
	b, _ := json.Marshal(r) // strings and ints always encode
	return b
}

func hashOf(r record) string {
	r.Hash = ""
	h := sha256.Sum256(encode(r))
	return hex.EncodeToString(h[:])
}

// File is where records go. Sync must make them durable.
type File interface {
	io.Writer
	Sync() error
}

// Ledger appends records. The first persistence failure is permanent.
type Ledger struct {
	mu             sync.Mutex
	f              File
	now            func() time.Time
	seq, size      int
	head           string
	limit, reserve int
	ended          bool
	err            error
	key            []byte
	runID          string
}

// New starts a ledger with its run-start record, written durably.
func New(f File, runID string, uid int, now func() time.Time) (*Ledger, error) {
	if !runIDs.MatchString(runID) {
		return nil, ErrRecord
	}
	l := &Ledger{f: f, now: now, head: genesis, limit: MaxSize, reserve: reserved, runID: runID}
	if err := l.write("run-start", map[string]string{"run_id": runID, "uid": itoa(uid)}); err != nil {
		return nil, err
	}
	return l, nil
}

// Confidential seals subsequent event data. Only publication and file integrity
// fields remain visible. It must be enabled before the first event.
func (l *Ledger) Confidential(key []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(key) != 32 || l.seq != 1 || l.key != nil || l.ended {
		return ErrRecord
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("infraguard confidential audit v1"))
	l.key = mac.Sum(nil)
	return nil
}

// Close erases the derived key when the run ends.
func (l *Ledger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.key)
	l.key = nil
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func bounded(v string) string {
	v = output.Redact(output.Clean(v))
	if len(v) <= maxValue {
		return v
	}
	n := maxValue - len("[TRUNCATED]")
	for n > 0 && !utf8.RuneStart(v[n]) {
		n--
	}
	return v[:n] + "[TRUNCATED]"
}

// Append records one event and makes it durable before returning, so that
// nothing need happen that is not already on record.
func (l *Ledger) Append(typ string, data map[string]string) error {
	if typ == "run-start" {
		return ErrRecord
	}
	return l.write(typ, data)
}

func (l *Ledger) write(typ string, data map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	if l.ended || !slices.Contains(types, typ) || len(data) > maxFields {
		return ErrRecord
	}
	clean := make(map[string]string, len(data))
	for k, v := range data {
		if !key.MatchString(k) {
			return ErrRecord
		}
		clean[k] = bounded(v)
	}
	if l.key != nil {
		raw, err := json.Marshal(clean)
		if err != nil {
			return ErrRecord
		}
		sealed, err := protection.SealStored(l.key, l.runID, "audit-event-"+itoa(l.seq+1), raw)
		clear(raw)
		if err != nil {
			return ErrRecord
		}
		public := map[string]string{"sealed": base64.StdEncoding.EncodeToString(sealed)}
		var visible []string
		switch typ {
		case "input", "evidence":
			visible = []string{"file", "sha256", "plain_sha256", "key_id"}
		case "report-publishing":
			visible = []string{"sha256"}
		case "run-end":
			visible = []string{"sha256", "execution"}
		}
		for _, k := range visible {
			if v, ok := clean[k]; ok {
				public[k] = v
			}
		}
		clean = public
	}
	r := record{Seq: l.seq + 1, Time: l.now().UTC().Format(time.RFC3339Nano), Type: typ, Data: clean, Prev: l.head}
	r.Hash = hashOf(r)
	line := append(encode(r), '\n')
	room := l.limit - l.reserve
	if slices.Contains(terminal, typ) {
		room = l.limit
	}
	if len(line) > MaxLine {
		return ErrRecord
	}
	if l.size+len(line) > room {
		return ErrFull
	}
	n, err := l.f.Write(line)
	if err == nil && n < len(line) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = l.f.Sync()
	}
	if err != nil {
		l.err = err
		return err
	}
	l.seq, l.head, l.size = r.Seq, r.Hash, l.size+len(line)
	l.ended = typ == "run-end"
	return nil
}

// Err is the persistence failure, if any.
func (l *Ledger) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Size is the ledger's current durable byte size, so a caller can account
// for it against a budget that spans more than this one file.
func (l *Ledger) Size() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return int64(l.size)
}

// Head is the last durable sequence number and hash.
func (l *Ledger) Head() (int, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.head
}

// Summary is what a verified ledger says.
type Summary struct {
	RunID        string
	Records      int
	Head         string
	Hashes       []string // by sequence number, from 1
	Published    string   // report digest announced before publication
	PublishedAt  int      // seq of the report-publishing record itself
	Ended        bool     // run-end follows, with the same digest
	Execution    string   // the run-end's own recorded execution state
	SealedEvents bool     // at least one event contains a sealed payload
}

// Verify reads a whole ledger and checks its form, order and chain.
func Verify(in io.Reader) (Summary, error) {
	var s Summary
	br := bufio.NewReaderSize(io.LimitReader(in, MaxSize+1), MaxLine+1)
	prev, size := genesis, 0
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			break
		}
		size += len(line)
		if err != nil || size > MaxSize || s.Ended {
			return Summary{}, ErrTampered
		}
		var r record
		body := line[:len(line)-1]
		// Re-encoding must give the same bytes: no extra, duplicate or
		// reformatted fields.
		if json.Unmarshal(body, &r) != nil || !bytes.Equal(encode(r), body) ||
			r.Seq != s.Records+1 || r.Prev != prev || r.Hash != hashOf(r) || !slices.Contains(types, r.Type) {
			return Summary{}, ErrTampered
		}
		if (r.Seq == 1) != (r.Type == "run-start") {
			return Summary{}, ErrTampered
		}
		if r.Seq > 1 && r.Data["sealed"] != "" {
			s.SealedEvents = true
		}
		switch r.Type {
		case "run-start":
			if !runIDs.MatchString(r.Data["run_id"]) {
				return Summary{}, ErrTampered
			}
			s.RunID = r.Data["run_id"]
		case "report-publishing":
			if s.Published != "" || r.Data["sha256"] == "" {
				return Summary{}, ErrTampered
			}
			s.Published = r.Data["sha256"]
			s.PublishedAt = r.Seq
		case "run-end":
			// A run-end record is always terminal (enforced above via
			// s.Ended on the next iteration). One whose digest does not
			// match the announced publication is a lifecycle violation, not
			// merely an unended run: reject the whole ledger rather than
			// silently reporting Ended=false and continuing to parse past it.
			// Its execution field is captured so the caller can bind it
			// against the published report's own Execution: the ledger and
			// the report must agree on how the run ended, not merely both
			// independently verify.
			if s.Published == "" || r.Data["sha256"] != s.Published ||
				!slices.Contains(executionStates, r.Data["execution"]) {
				return Summary{}, ErrTampered
			}
			s.Ended = true
			s.Execution = r.Data["execution"]
		}
		s.Records, s.Head, prev = r.Seq, r.Hash, r.Hash
		s.Hashes = append(s.Hashes, r.Hash)
	}
	if s.Records == 0 {
		return Summary{}, ErrTampered
	}
	return s, nil
}

// Restrict lowers the size limit and sets the space kept for final records. It
// can never raise the limit.
func (l *Ledger) Restrict(limit, reserve int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit < l.limit {
		l.limit, l.reserve = limit, reserve
	}
}
