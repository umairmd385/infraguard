// Package protection seals bounded exports with AES-256-GCM.
// It does not redact, validate, or change the underlying evidence.
package protection

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
)

const MaxPlaintext = 64 << 20
const MaxEnvelope = MaxPlaintext + 64

var ErrProtected = errors.New("invalid protected export or key")

func header(kind string) ([]byte, error) {
	var id byte
	switch kind {
	case "snapshot":
		id = 1
	case "evidence":
		id = 2
	default:
		return nil, ErrProtected
	}
	return []byte{'I', 'G', 'P', 'R', 'O', 'T', 1, id}, nil
}

func aead(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrProtected
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrProtected
	}
	return cipher.NewGCM(block)
}

// ParseKey accepts a 256-bit hex key supplied through a private file.
func ParseKey(raw []byte) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, ErrProtected
	}
	return key, nil
}

// Seal authenticates the version and kind along with the original bytes.
func Seal(kind string, key, plaintext []byte) ([]byte, error) {
	h, err := header(kind)
	if err != nil || len(plaintext) > MaxPlaintext {
		return nil, ErrProtected
	}
	a, err := aead(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte{}, h...), nonce...)
	return a.Seal(out, nonce, plaintext, h), nil
}

// Open refuses a wrong kind, version, key or modified ciphertext.
func Open(kind string, key, envelope []byte) ([]byte, error) {
	h, err := header(kind)
	if err != nil || len(envelope) > MaxEnvelope || len(envelope) < len(h) || string(envelope[:len(h)]) != string(h) {
		return nil, ErrProtected
	}
	a, err := aead(key)
	if err != nil || len(envelope) < len(h)+a.NonceSize()+a.Overhead() {
		return nil, ErrProtected
	}
	nonce := envelope[len(h) : len(h)+a.NonceSize()]
	raw, err := a.Open(nil, nonce, envelope[len(h)+a.NonceSize():], h)
	if err != nil || len(raw) > MaxPlaintext {
		clear(raw)
		return nil, ErrProtected
	}
	return raw, nil
}
