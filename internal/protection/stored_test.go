package protection

import (
	"bytes"
	"strings"
	"testing"
)

func TestStoredFilesAreBoundToTheirRunAndName(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	run := strings.Repeat("a", 32)
	plain := []byte("inventory with s3cr3t")
	sealed, err := SealStored(key, run, "input-snapshot.json", plain)
	if err != nil || bytes.Contains(sealed, []byte("s3cr3t")) {
		t.Fatal(err)
	}
	again, _ := SealStored(key, run, "input-snapshot.json", plain)
	if bytes.Equal(sealed, again) {
		t.Fatal("nonce reused")
	}
	got, err := OpenStored(key, run, "input-snapshot.json", sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal(err)
	}
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)-1] ^= 1
	for label, c := range map[string]struct {
		key, body []byte
		run, name string
	}{
		"other key":  {bytes.Repeat([]byte{2}, 32), sealed, run, "input-snapshot.json"},
		"other run":  {key, sealed, strings.Repeat("b", 32), "input-snapshot.json"},
		"other name": {key, sealed, run, "evidence-000001.json"},
		"altered":    {key, flipped, run, "input-snapshot.json"},
		"truncated":  {key, sealed[:20], run, "input-snapshot.json"},
		"short key":  {key[:16], sealed, run, "input-snapshot.json"},
	} {
		if out, err := OpenStored(c.key, c.run, c.name, c.body); err == nil || out != nil {
			t.Errorf("%s: opened", label)
		}
	}
	if KeyID(key) == KeyID(bytes.Repeat([]byte{2}, 32)) || len(KeyID(key)) != 16 {
		t.Error("key id")
	}
}
