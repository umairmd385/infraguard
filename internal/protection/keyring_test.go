package protection

import (
	"bytes"
	"testing"
)

func TestKeyringRotationAndRetirement(t *testing.T) {
	a, b := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	r, err := NewKeyring(a)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old, err := r.Seal("run", "report", []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Rotate(b); err != nil {
		t.Fatal(err)
	}
	newer, err := r.Seal("run", "report", []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sealed []byte
		want   string
	}{{old, "old"}, {newer, "new"}} {
		got, err := r.Open("run", "report", tc.sealed)
		if err != nil || string(got) != tc.want {
			t.Fatal(err)
		}
	}
	if err = r.Retire(KeyID(b)); err == nil {
		t.Fatal("retired active key")
	}
	if err = r.Retire(KeyID(a)); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Open("run", "report", old); err == nil {
		t.Fatal("opened retired key")
	}
	if _, err = r.Open("other", "report", newer); err == nil {
		t.Fatal("accepted wrong run")
	}
	r.Close()
	if _, err = r.Seal("run", "report", nil); err == nil {
		t.Fatal("sealed after close")
	}
}
