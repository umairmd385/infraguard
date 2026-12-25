//go:build linux

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umairmd385/infraguard/internal/audit"
)

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestAddInputIsVerified(t *testing.T) {
	raw := []byte("{}")
	const name = "input-snapshot.json"
	publish := func(t *testing.T, snapshot string, extra func(*Run)) (string, string) {
		root := rootDir(t)
		r := create(t, root, id('a'))
		must(t, r.AddInput(raw))
		if r.written != int64(len(raw)) || r.evidenced != 0 {
			t.Errorf("written %d, evidenced %d", r.written, r.evidenced)
		}
		if extra != nil {
			extra(r)
		}
		rep := report(id('a'))
		if snapshot != "" {
			rep.Digests["snapshot"] = snapshot
		}
		_, err := r.Publish(rep)
		must(t, err)
		must(t, r.Close())
		return root, filepath.Join(root, id('a'), name)
	}

	for _, snapshot := range []string{"", digestOf(raw)} {
		root, path := publish(t, snapshot, nil)
		if res := inspect(t, root, id('a')); !res.Published {
			t.Fatalf("snapshot digest %q: %s", snapshot, res.Reason)
		}
		got, err := os.ReadFile(path)
		must(t, err)
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 || !bytes.Equal(got, raw) {
			t.Errorf("%v %v %q", st.Mode(), err, got)
		}
	}

	for label, tamper := range map[string]func(string){
		"rewritten": func(p string) { must(t, os.WriteFile(p, []byte("[]"), 0o600)) },
		"removed":   func(p string) { must(t, os.Remove(p)) },
	} {
		root, path := publish(t, digestOf(raw), nil)
		tamper(path)
		incomplete(t, root, id('a'), label)
	}

	root, _ := publish(t, digestOf([]byte("other")), nil)
	incomplete(t, root, id('a'), "report of another snapshot")

	// Records this package never writes.
	root, _ = publish(t, "", func(r *Run) {
		must(t, r.append("input", map[string]string{"file": name, "sha256": digestOf(raw)}))
	})
	incomplete(t, root, id('a'), "two input records")
	root = rootDir(t)
	r := create(t, root, id('a'))
	must(t, r.AddEvidence(evidence(t, "x")))
	body, err := os.ReadFile(filepath.Join(root, id('a'), "evidence-000001.json"))
	must(t, err)
	must(t, r.append("input", map[string]string{"file": "evidence-000001.json", "sha256": digestOf(body)}))
	_, err = r.Publish(report(id('a')))
	must(t, err)
	incomplete(t, root, id('a'), "input record naming another file")
}

func TestAddInputRefuses(t *testing.T) {
	root := rootDir(t)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := Create(parent, root, id('a'), now)
	must(t, err)
	t.Cleanup(func() { _ = r.Close() })
	dir := filepath.Join(root, id('a'))
	refused := func(raw []byte, want error) {
		t.Helper()
		before := names(t, dir)
		if err := r.AddInput(raw); !errors.Is(err, want) {
			t.Errorf("got %v, want %v", err, want)
		}
		if after := names(t, dir); after != before {
			t.Errorf("files %q, were %q", after, before)
		}
	}
	refused(nil, ErrInput)
	refused(make([]byte, maxInput+1), ErrInput)
	if err := r.Audit("input", map[string]string{"file": "x"}); !errors.Is(err, audit.ErrRecord) {
		t.Errorf("input record from outside: %v", err)
	}
	// A refused input stops nothing, and the largest allowed one is kept.
	must(t, r.AddInput(make([]byte, maxInput)))
	refused([]byte("{}"), ErrInput)
	must(t, r.Err())
	cancel()
	refused([]byte("{}"), context.Canceled)

	root = rootDir(t)
	parent, cancel = context.WithCancel(context.Background())
	r, err = Create(parent, root, id('a'), now)
	must(t, err)
	dir = filepath.Join(root, id('a'))
	cancel()
	refused([]byte("{}"), context.Canceled)
	must(t, r.Close())
	refused([]byte("{}"), ErrClosed)
}

func TestAddInputFailuresEndTheRun(t *testing.T) {
	for label, arrange := range map[string]func(*testing.T, *Run, string){
		"short write": func(t *testing.T, _ *Run, _ string) { inject(t, "write", "input-snapshot.json", true) },
		"sync":        func(t *testing.T, _ *Run, _ string) { inject(t, "sync", "input-snapshot.json", false) },
		"budget":      func(_ *testing.T, r *Run, _ string) { r.limits.disk = r.diskUsed() + audit.MaxLine },
		"planted file": func(t *testing.T, _ *Run, dir string) {
			must(t, os.WriteFile(filepath.Join(dir, "input-snapshot.json"), []byte("planted"), 0o600))
		},
	} {
		t.Run(label, func(t *testing.T) {
			root := rootDir(t)
			r := create(t, root, id('a'))
			dir := filepath.Join(root, id('a'))
			arrange(t, r, dir)
			if err := r.AddInput([]byte("{}")); err == nil || r.Err() == nil {
				t.Fatalf("%v, run error %v", err, r.Err())
			}
			if _, err := r.Publish(report(id('a'))); !errors.Is(err, ErrNotComplete) {
				t.Errorf("complete report: %v", err)
			}
			if label == "planted file" {
				if b, _ := os.ReadFile(filepath.Join(dir, "input-snapshot.json")); !strings.Contains(string(b), "planted") {
					t.Errorf("overwritten: %q", b)
				}
			}
		})
	}
}
