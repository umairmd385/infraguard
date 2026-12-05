package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

var run = strings.Repeat("cd", 16)

type file struct {
	bytes.Buffer
	writeErr, syncErr error
	short             bool
	syncs             int
}

func (f *file) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	if f.short {
		return f.Buffer.Write(p[:len(p)/2])
	}
	return f.Buffer.Write(p)
}

func (f *file) Sync() error { f.syncs++; return f.syncErr }

func clock() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }

func ledger(t *testing.T) (*file, *Ledger) {
	t.Helper()
	f := &file{}
	l, err := New(f, run, 1000, clock)
	if err != nil {
		t.Fatal(err)
	}
	return f, l
}

func sample(t *testing.T) string {
	t.Helper()
	f, l := ledger(t)
	for _, r := range []struct {
		typ  string
		data map[string]string
	}{
		{"authorization", map[string]string{"decision": "allowed", "asset": "a.example"}},
		{"report-publishing", map[string]string{"sha256": strings.Repeat("1", 64)}},
		{"run-end", map[string]string{"execution": "complete", "sha256": strings.Repeat("1", 64)}},
	} {
		if err := l.Append(r.typ, r.data); err != nil {
			t.Fatal(err)
		}
	}
	return f.String()
}

func TestLedgerRoundTrip(t *testing.T) {
	f, l := ledger(t)
	if err := l.Append("error", map[string]string{"code": "x"}); err != nil {
		t.Fatal(err)
	}
	seq, head := l.Head()
	got, err := Verify(strings.NewReader(f.String()))
	if err != nil || got.RunID != run || got.Records != 2 || seq != 2 || got.Head != head || got.Ended || f.syncs != 2 {
		t.Fatalf("%+v %v syncs=%d", got, err, f.syncs)
	}
	full, err := Verify(strings.NewReader(sample(t)))
	if err != nil || !full.Ended || full.Published != strings.Repeat("1", 64) || full.Records != 4 ||
		full.Hashes[0] == "" || len(full.Hashes) != 4 {
		t.Fatalf("%+v %v", full, err)
	}
}

func TestModificationDeletionAndReorderingAreDetected(t *testing.T) {
	good := sample(t)
	lines := strings.SplitAfter(strings.TrimSuffix(good, "\n"), "\n")
	join := func(l ...string) string { return strings.TrimSuffix(strings.Join(l, ""), "\n") + "\n" }
	for name, doc := range map[string]string{
		"value changed":     strings.Replace(good, `"decision":"allowed"`, `"decision":"denied!"`, 1),
		"time changed":      strings.Replace(good, "12:00:00", "12:00:01", 1),
		"first deleted":     join(lines[1:]...),
		"middle deleted":    join(lines[0], lines[2], lines[3]),
		"reordered":         join(lines[0], lines[2], lines[1]+"\n", lines[3]),
		"duplicated":        join(lines[0], lines[1], lines[1], lines[2], lines[3]),
		"whitespace added":  strings.Replace(good, `"seq":2`, `"seq": 2`, 1),
		"field added":       strings.Replace(good, `"seq":2`, `"seq":2,"x":1`, 1),
		"duplicate key":     strings.Replace(good, `"seq":2`, `"seq":9,"seq":2`, 1),
		"partial last line": good[:len(good)-10],
		"missing newline":   strings.TrimSuffix(good, "\n"),
		"trailing garbage":  good + "x\n",
		"empty":             "",
		"after end":         good + lines[1],
		"line too long":     good + strings.Repeat("a", MaxLine+1) + "\n",
	} {
		if _, err := Verify(strings.NewReader(doc)); !errors.Is(err, ErrTampered) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Truncation at a record boundary leaves a valid chain: it is visible only
// because the end record is missing.
func TestTruncationAtABoundaryShowsAsNotEnded(t *testing.T) {
	lines := strings.SplitAfter(sample(t), "\n")
	got, err := Verify(strings.NewReader(lines[0] + lines[1]))
	if err != nil || got.Ended || got.Published != "" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRecordsAreRedactedBoundedAndTyped(t *testing.T) { // AT-17
	f, l := ledger(t)
	long := strings.Repeat("a", 5000)
	if err := l.Append("error", map[string]string{"code": "password=SEEDSECRET\x1b\n", "long": long}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.String(), "SEEDSECRET") || strings.Contains(f.String(), long) ||
		strings.Count(f.String(), "\n") != 2 {
		t.Fatalf("unsafe record: %s", f.String()[:300])
	}
	many := map[string]string{}
	for i := range maxFields + 1 {
		many["k"+strings.Repeat("x", i)] = "v"
	}
	for name, err := range map[string]error{
		"unknown type": l.Append("anything", nil),
		"second start": l.Append("run-start", nil),
		"bad key":      l.Append("error", map[string]string{"Bad Key": "v"}),
		"too many":     l.Append("error", many),
	} {
		if !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if l.Err() != nil {
		t.Fatal("a refused record must not break the ledger")
	}
}

func TestPersistenceFailuresAreSticky(t *testing.T) {
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		set  func(*file)
		want error
	}{
		"write error": {func(f *file) { f.writeErr = boom }, boom},
		"short write": {func(f *file) { f.short = true }, io.ErrShortWrite},
		"sync error":  {func(f *file) { f.syncErr = boom }, boom},
	} {
		f, l := ledger(t)
		c.set(f)
		if err := l.Append("error", nil); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		*f = file{}
		if err := l.Append("error", nil); !errors.Is(err, c.want) || !errors.Is(l.Err(), c.want) || f.Len() != 0 {
			t.Errorf("%s: ledger recovered: %v", name, err)
		}
	}
	if _, err := New(&file{writeErr: boom}, run, 0, clock); !errors.Is(err, boom) {
		t.Errorf("start: %v", err)
	}
}

func TestLimitKeepsRoomForTheFinalRecords(t *testing.T) { // RESOURCE-LIMITS
	f, l := ledger(t)
	l.limit, l.reserve = 4096, 1500
	var err error
	for range 100 {
		if err = l.Append("error", map[string]string{"code": "x"}); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrFull) || f.Len() > 4096-1500 {
		t.Fatalf("err=%v size=%d", err, f.Len())
	}
	for _, rec := range []struct {
		typ  string
		data map[string]string
	}{
		{"report-publishing", map[string]string{"sha256": strings.Repeat("1", 64)}},
		{"run-end", map[string]string{"sha256": strings.Repeat("1", 64), "execution": "complete"}},
	} {
		if err := l.Append(rec.typ, rec.data); err != nil {
			t.Fatalf("%s: %v", rec.typ, err)
		}
	}
	if _, err := Verify(strings.NewReader(f.String())); err != nil || f.Len() > 4096 {
		t.Fatalf("%v size=%d", err, f.Len())
	}
	if !errors.Is(l.Append("error", nil), ErrRecord) {
		t.Error("record accepted after run-end")
	}
}

// A run-end whose digest does not match the announced publication is a
// lifecycle violation: the whole ledger must be rejected, not merely
// reported as unended while later records are still parsed (M1E-H04).
func TestMismatchedRunEndDigestIsTampered(t *testing.T) {
	f, l := ledger(t)
	if err := l.Append("report-publishing", map[string]string{"sha256": strings.Repeat("1", 64)}); err != nil {
		t.Fatal(err)
	}
	if err := l.Append("run-end", map[string]string{"execution": "complete", "sha256": strings.Repeat("2", 64)}); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(strings.NewReader(f.String())); !errors.Is(err, ErrTampered) {
		t.Fatalf("mismatched run-end digest: got %v, want ErrTampered", err)
	}
}

// A run-end with no prior report-publishing record is equally a lifecycle
// violation, not merely an unended run.
func TestRunEndWithoutPublicationIsTampered(t *testing.T) {
	f, l := ledger(t)
	if err := l.Append("run-end", map[string]string{"execution": "aborted", "sha256": strings.Repeat("1", 64)}); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(strings.NewReader(f.String())); !errors.Is(err, ErrTampered) {
		t.Fatalf("run-end without publication: got %v, want ErrTampered", err)
	}
}

func FuzzVerify(f *testing.F) {
	f.Add("")
	f.Add("{}\n")
	f.Add(`{"seq":1,"time":"x","type":"run-start","data":{},"prev":"","hash":""}` + "\n")
	f.Fuzz(func(t *testing.T, doc string) {
		got, err := Verify(strings.NewReader(doc))
		if err == nil && (got.Records < 1 || got.RunID == "") {
			t.Fatalf("accepted %q as %+v", doc, got)
		}
	})
}

// A record replaced by one with a correctly recomputed hash is caught only by
// the next record's link to the original.
func TestRehashedReplacementBreaksTheLink(t *testing.T) {
	lines := strings.SplitAfter(strings.TrimSuffix(sample(t), "\n"), "\n")
	var r record
	if err := json.Unmarshal([]byte(strings.TrimSuffix(lines[1], "\n")), &r); err != nil {
		t.Fatal(err)
	}
	r.Data["decision"] = "denied"
	r.Hash = hashOf(r)
	lines[1] = string(encode(r)) + "\n"
	if _, err := Verify(strings.NewReader(strings.Join(lines, "") + "\n")); !errors.Is(err, ErrTampered) {
		t.Fatalf("forged record accepted: %v", err)
	}
}
