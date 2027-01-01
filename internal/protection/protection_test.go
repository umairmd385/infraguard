package protection

import (
	"bytes"
	"testing"
)

func TestProtectedExport(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	plain := []byte(`{"secret":"sensitive"}`)
	a, err := Seal("snapshot", key, plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal("snapshot", key, plain)
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("nonce reuse or seal failure")
	}
	if bytes.Contains(a, plain) {
		t.Fatal("plaintext in envelope")
	}
	got, err := Open("snapshot", key, a)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("round trip failed")
	}
	for _, tc := range []struct {
		kind      string
		key, data []byte
	}{
		{"evidence", key, a}, {"snapshot", bytes.Repeat([]byte{2}, 32), a}, {"snapshot", key, a[:8]},
		{"snapshot", key, append(append([]byte{}, a[:len(a)-1]...), a[len(a)-1]^1)},
		{"snapshot", key, append([]byte("BAD"), a[3:]...)},
	} {
		if _, err := Open(tc.kind, tc.key, tc.data); err == nil {
			t.Fatal("accepted invalid envelope")
		}
	}
	if _, err := ParseKey([]byte("not a key")); err == nil {
		t.Fatal("accepted invalid key")
	}
	if _, err := Seal("unknown", key, plain); err == nil {
		t.Fatal("accepted unknown kind")
	}
}

func TestStoredNoncesDistinctForRepeatedSeals(t *testing.T) {
	key := bytes.Repeat([]byte{0x41}, 32)
	seen := make(map[string]bool)
	for i := 0; i < 256; i++ {
		sealed, err := SealStored(key, "synthetic-run", "evidence", []byte("synthetic"))
		if err != nil {
			t.Fatal(err)
		}
		nonce := string(sealed[len(storedHeader)+keyIDLen : len(storedHeader)+keyIDLen+12])
		if seen[nonce] {
			t.Fatal("repeated GCM nonce")
		}
		seen[nonce] = true
	}
}
