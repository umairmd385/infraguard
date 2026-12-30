//go:build linux

package store

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// A temporary that cannot be removed changes no verdict: a published run stays
// verified, an unpublished one stays incomplete, and either way the report
// directory is released for the next run.
func TestFailedCleanupChangesNoVerdictAndReleasesTheDirectory(t *testing.T) {
	for _, publish := range []bool{true, false} {
		root := rootDir(t)
		r := create(t, root, id('a'))
		old := unlinkAt
		unlinkAt = func(int, string) error { return unix.EIO }
		t.Cleanup(func() { unlinkAt = old })
		if publish {
			_, err := r.Publish(report(id('a')))
			must(t, err)
		}
		must(t, r.Close())
		must(t, r.Close()) // releasing twice is harmless
		unlinkAt = old
		if res := inspect(t, root, id('a')); res.Published != publish {
			t.Errorf("publish=%v: %+v", publish, res)
		}
		if _, err := r.Publish(report(id('a'))); !errors.Is(err, ErrClosed) {
			t.Errorf("publish after close: %v", err)
		}
		next, err := Create(context.Background(), root, id('b'), now)
		must(t, err) // the lock was released
		must(t, next.Close())
	}
}
