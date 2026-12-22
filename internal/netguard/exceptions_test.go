package netguard

import (
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
)

func TestRecordExceptions(t *testing.T) {
	list := []findings.Exception{
		{ID: "EX-1", Fingerprint: "f1", DocumentSHA256: "d1", NotAfter: time.Date(2027, 3, 22, 0, 0, 0, 0, time.UTC)},
		{ID: "EX-2", Fingerprint: "f2", DocumentSHA256: "d2", NotAfter: time.Date(2027, 3, 23, 0, 0, 0, 0, time.UTC)},
	}
	exceptions := func(f *fakeStore) (out []map[string]string) {
		for _, r := range f.logged {
			if r["_type"] == "exception" {
				out = append(out, r)
			}
		}
		return out
	}

	g, fs, _, _ := newGuard(t)
	if err := g.RecordExceptions(list); err != nil {
		t.Fatal(err)
	}
	got := exceptions(fs)
	if len(got) != 2 || !maps.Equal(got[0], map[string]string{"_type": "exception", "exception_id": "EX-1",
		"fingerprint": "f1", "document_sha256": "d1", "not_after": "2027-03-22T00:00:00Z"}) {
		t.Errorf("%v", got)
	}

	// A record that cannot be written ends the guard, like any other.
	g, fs, _, _ = newGuard(t)
	fs.failOn = func(typ string, _ map[string]string) error {
		if typ == "exception" {
			return audit.ErrRecord
		}
		return nil
	}
	if err := g.RecordExceptions(list); !errors.Is(err, audit.ErrRecord) {
		t.Errorf("got %v", err)
	}
	if len(exceptions(fs)) != 0 || g.latched() == nil {
		t.Errorf("recorded %v, latched %v", exceptions(fs), g.latched())
	}
	select {
	case <-g.Ended():
	default:
		t.Error("the guard goes on")
	}
}
