//go:build linux

package store

import (
	"errors"
	"testing"

	"github.com/umairmd385/infraguard/internal/audit"
)

// P3-R1 H01/H02: a run whose record was refused is not one whose guarantees held.
// Nothing but an aborted report may be published for it.

// published publishes an aborted report and checks that it counts, but not as success.
func published(t *testing.T, r *Run, root string) {
	t.Helper()
	if _, err := r.Publish(aborted(r.id)); err != nil {
		t.Fatalf("aborted publication: %v", err)
	}
	if res := inspect(t, root, r.id); !res.Published || res.Succeeded() {
		t.Fatalf("%+v", res)
	}
}

func TestRefusedRecordForbidsACompleteReport(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	// refused by the real ledger: not a write failure, so Err stays nil
	if err := r.Audit("connection", map[string]string{"Not A Key": "x"}); !errors.Is(err, audit.ErrRecord) {
		t.Fatal(err)
	}
	if r.Err() != nil {
		t.Fatal(r.Err())
	}
	if r.Context().Err() == nil {
		t.Error("work derived from the run was not cancelled")
	}
	if err := r.Audit("connection", map[string]string{"check": "x"}); !errors.Is(err, audit.ErrRecord) {
		t.Errorf("a later record: %v", err)
	}
	if err := r.AddEvidence(evidence(t, "v")); err == nil {
		t.Error("later evidence was accepted")
	}
	for _, execution := range []string{"complete", "incomplete"} {
		rep := report(id('a'))
		rep.Execution = execution
		if _, err := r.Publish(rep); !errors.Is(err, ErrNotComplete) {
			t.Fatalf("%s: %v", execution, err)
		}
		// refused before anything was written, so the storage has not failed
		if err := r.Err(); err != nil {
			t.Fatalf("%s: %v", execution, err)
		}
	}
	published(t, r, root)
}

// A distrust raised while the report is being written is honoured up to the
// commit point and, like a cancellation, not beyond it.
func TestDistrustDuringPublication(t *testing.T) {
	for stage, retracts := range map[string]bool{"partial-half": true, "written-charged": true, "cutoff": false} {
		t.Run(stage, func(t *testing.T) {
			root := rootDir(t)
			r := create(t, root, id('a'))
			old := crash
			t.Cleanup(func() { crash = old })
			crash = func(at string) {
				if at == stage {
					r.Distrust(audit.ErrRecord) // Publish holds the lock: this must not block
				}
			}
			_, err := r.Publish(report(id('a')))
			crash = old
			if !retracts {
				if err != nil || !inspect(t, root, id('a')).Succeeded() {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrNotComplete) {
				t.Fatal(err)
			}
			incomplete(t, root, id('a'), stage)
			published(t, r, root)
		})
	}
}
