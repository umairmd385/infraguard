package protection

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// The files a run keeps encrypted: header, key id, nonce, ciphertext. The run
// and file name are authenticated with them, so a file cannot be moved or
// swapped for another.
var storedHeader = []byte{'I', 'G', 'P', 'R', 'O', 'T', 2, 0}

const keyIDLen = 16

// StoredOverhead is how much larger a stored file is than its content.
const StoredOverhead = 8 + keyIDLen + 12 + 16

// KeyID names a key without revealing it.
func KeyID(key []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("infraguard key id\x00"))
	_, _ = h.Write(key)
	return hex.EncodeToString(h.Sum(nil))[:keyIDLen]
}

func storedAAD(head []byte, runID, name string) []byte {
	return append(append([]byte{}, head...), runID+"\x00"+name...)
}

// SealStored encrypts one run file.
func SealStored(key []byte, runID, name string, plaintext []byte) ([]byte, error) {
	a, err := aead(key)
	if err != nil || len(plaintext) > MaxPlaintext {
		return nil, ErrProtected
	}
	head := append(append([]byte{}, storedHeader...), KeyID(key)...)
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	return a.Seal(append(append([]byte{}, head...), nonce...), nonce, plaintext, storedAAD(head, runID, name)), nil
}

// OpenStored returns the content of a run file sealed for this run and name.
func OpenStored(key []byte, runID, name string, sealed []byte) ([]byte, error) {
	a, err := aead(key)
	const head = 8 + keyIDLen
	if err != nil || len(sealed) > MaxPlaintext+StoredOverhead || len(sealed) < head+a.NonceSize()+a.Overhead() ||
		string(sealed[:8]) != string(storedHeader) {
		return nil, ErrProtected
	}
	if subtle.ConstantTimeCompare(sealed[8:head], []byte(KeyID(key))) != 1 {
		return nil, ErrProtected
	}
	nonce := sealed[head : head+a.NonceSize()]
	out, err := a.Open(nil, nonce, sealed[head+a.NonceSize():], storedAAD(sealed[:head], runID, name))
	if err != nil {
		return nil, ErrProtected
	}
	return out, nil
}
