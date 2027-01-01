package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/protection"
)

type memoryFile struct{ bytes.Buffer }

func (*memoryFile) Sync() error { return nil }

func TestConfidentialLedger(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	key := bytes.Repeat([]byte{0x42}, 32)
	f := new(memoryFile)
	l, err := New(f, id, 42, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Confidential(key); err != nil {
		t.Fatal(err)
	}
	if err := l.Append("query", map[string]string{"target": "private-resource-name"}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(f.Bytes(), []byte("private-resource-name")) {
		t.Fatal("event leaked")
	}
	if err := l.Append("report-publishing", map[string]string{"sha256": "digest"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Append("run-end", map[string]string{"sha256": "digest", "execution": "complete"}); err != nil {
		t.Fatal(err)
	}
	s, err := Verify(bytes.NewReader(f.Bytes()))
	if err != nil || !s.Ended || s.Published != "digest" {
		t.Fatalf("%+v %v", s, err)
	}
	var event record
	if err := json.Unmarshal(bytes.Split(f.Bytes(), []byte("\n"))[1], &event); err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(event.Data["sealed"])
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("infraguard confidential audit v1"))
	derived := mac.Sum(nil)
	defer clear(derived)
	plain, err := protection.OpenStored(derived, id, "audit-event-2", sealed)
	if err != nil || !bytes.Contains(plain, []byte("private-resource-name")) {
		t.Fatal("cannot recover event")
	}
	if _, err := protection.OpenStored(derived, id, "audit-event-3", sealed); err == nil {
		t.Fatal("accepted event substitution")
	}
	export, err := ExportConfidential(f.Bytes(), key, id)
	if err != nil || !bytes.Contains(export, []byte("private-resource-name")) {
		t.Fatal("cannot export confidential ledger", err)
	}
	selected, err := ExportConfidentialWithKeys(f.Bytes(), id, bytes.Repeat([]byte{0x43}, 32), key)
	if err != nil || !bytes.Equal(selected, export) {
		t.Fatal("cannot select historical ledger key", err)
	}
	if _, err := ExportConfidentialWithKeys(f.Bytes(), id, bytes.Repeat([]byte{0x43}, 32)); err == nil {
		t.Fatal("accepted missing ledger key")
	}
	if _, err := ExportConfidential(f.Bytes(), bytes.Repeat([]byte{0x43}, 32), id); err == nil {
		t.Fatal("accepted incorrect key")
	}
	if err := VerifyConfidential(f.Bytes(), key, id); err != nil {
		t.Fatal(err)
	}
	if VerifyConfidential(f.Bytes(), bytes.Repeat([]byte{0x43}, 32), id) == nil {
		t.Fatal("verified with incorrect key")
	}

}

func TestConfidentialAuditRejectsRehashedForgery(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	key := bytes.Repeat([]byte{0x42}, 32)
	f := new(memoryFile)
	l, err := New(f, id, 42, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Confidential(key); err != nil {
		t.Fatal(err)
	}
	if err := l.Append("query", map[string]string{"target": "private-resource-name"}); err != nil {
		t.Fatal(err)
	}

	// An attacker can recompute the unkeyed chain. The encrypted event must
	// still authenticate even when the public chain is internally consistent.
	lines := bytes.Split(bytes.TrimSpace(f.Bytes()), []byte("\n"))
	var forged bytes.Buffer
	prev := genesis
	for i, line := range lines {
		var r record
		if json.Unmarshal(line, &r) != nil {
			t.Fatal("bad fixture")
		}
		if i == 1 {
			ciphertext, err := base64.StdEncoding.DecodeString(r.Data["sealed"])
			if err != nil {
				t.Fatal(err)
			}
			ciphertext[len(ciphertext)-1] ^= 1
			r.Data["sealed"] = base64.StdEncoding.EncodeToString(ciphertext)
		}
		r.Prev = prev
		r.Hash = hashOf(r)
		prev = r.Hash
		forged.Write(encode(r))
		forged.WriteByte('\n')
	}
	if _, err := Verify(bytes.NewReader(forged.Bytes())); err != nil {
		t.Fatal("fixture chain invalid", err)
	}
	if VerifyConfidential(forged.Bytes(), key, id) == nil {
		t.Fatal("accepted unauthenticated event")
	}
}
