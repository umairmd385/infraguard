//go:build linux

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/umairmd385/infraguard/internal/protection"
)

// With a key, the input and evidence never reach the disk in plaintext, the run
// still verifies without the key, and the key recovers the exact bytes.
func TestSealedRunKeepsNoPlaintext(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	key := bytes.Repeat([]byte{7}, 32)
	must(t, r.Seal(key))
	input := []byte(`{"inventory":"s3cr3t-input"}`)
	must(t, r.AddInput(input))
	must(t, r.AddEvidence(evidence(t, "s3cr3t-evidence")))
	_, err := r.Publish(report(id('a')))
	must(t, err)
	must(t, r.Close())
	dir := filepath.Join(root, id('a'))
	entries, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range entries {
		body, err := os.ReadFile(filepath.Join(dir, e.Name()))
		must(t, err)
		if bytes.Contains(body, []byte("s3cr3t")) {
			t.Errorf("%s holds plaintext", e.Name())
		}
	}
	if got, want := names(t, dir), "audit.jsonl evidence-000001.json.enc input-snapshot.json.enc report.json"; got != want {
		t.Fatalf("files: %s", got)
	}
	if res := inspect(t, root, id('a')); !res.Published {
		t.Fatal(res.Reason)
	}
	sealed, err := os.ReadFile(filepath.Join(dir, "input-snapshot.json.enc"))
	must(t, err)
	got, err := protection.OpenStored(key, id('a'), "input-snapshot.json", sealed)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatal(err)
	}
	for _, name := range []string{"input-snapshot.json.enc", "evidence-000001.json.enc"} {
		path := filepath.Join(dir, name)
		body, err := os.ReadFile(path)
		must(t, err)
		changed := bytes.Clone(body)
		changed[len(changed)-1] ^= 1
		must(t, os.WriteFile(path, changed, 0o600))
		incomplete(t, root, id('a'), name+" altered")
		must(t, os.Remove(path))
		incomplete(t, root, id('a'), name+" missing")
		must(t, os.WriteFile(path, body, 0o600))
	}
}

func TestSealRefusesALateOrShortKey(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	if r.Seal([]byte("short")) == nil {
		t.Error("short key accepted")
	}
	must(t, r.AddInput([]byte("{}")))
	if r.Seal(bytes.Repeat([]byte{7}, 32)) == nil {
		t.Error("key accepted after a file was stored in plaintext")
	}
}

// A sealed file that cannot be written leaves no verified run and no plaintext.
func TestSealedWriteFailureLeavesNoPlaintext(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	must(t, r.Seal(bytes.Repeat([]byte{7}, 32)))
	inject(t, "write", "input-snapshot.json.enc", true)
	if r.AddInput([]byte(`{"inventory":"s3cr3t-input-long-enough-to-be-split"}`)) == nil || r.Err() == nil {
		t.Fatal("short write accepted")
	}
	must(t, r.Close())
	incomplete(t, root, id('a'), "short write")
	entries, err := os.ReadDir(filepath.Join(root, id('a')))
	must(t, err)
	for _, e := range entries {
		body, err := os.ReadFile(filepath.Join(root, id('a'), e.Name()))
		must(t, err)
		if bytes.Contains(body, []byte("s3cr3t")) {
			t.Errorf("%s holds plaintext", e.Name())
		}
	}
}
