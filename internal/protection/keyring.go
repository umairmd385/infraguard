package protection

import (
	"bytes"
	"crypto/subtle"
	"sync"
)

// Keyring holds explicitly supplied storage keys. Rotation affects new writes
// only. Historical keys remain available until explicitly retired.
// The caller owns persistence and recovery of the supplied key material.
type Keyring struct {
	mu      sync.RWMutex
	current string
	keys    map[string][]byte
	closed  bool
}

func NewKeyring(key []byte) (*Keyring, error) {
	if len(key) != 32 {
		return nil, ErrProtected
	}
	id := KeyID(key)
	return &Keyring{current: id, keys: map[string][]byte{id: bytes.Clone(key)}}, nil
}

// Rotate selects a new key for future writes. It never rewrites old evidence.
func (r *Keyring) Rotate(key []byte) error {
	if len(key) != 32 {
		return ErrProtected
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.keys == nil {
		return ErrProtected
	}
	id := KeyID(key)
	if old, ok := r.keys[id]; ok {
		if subtle.ConstantTimeCompare(old, key) != 1 {
			return ErrProtected
		}
	} else {
		if len(r.keys) >= 32 {
			return ErrProtected
		}
		r.keys[id] = bytes.Clone(key)
	}
	r.current = id
	return nil
}

func (r *Keyring) Seal(runID, name string, plaintext []byte) ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.keys[r.current] == nil {
		return nil, ErrProtected
	}
	return SealStored(r.keys[r.current], runID, name, plaintext)
}

// Open selects exactly the key named by the authenticated envelope header.
// Unknown keys and malformed envelopes fail closed without trying other keys.
func (r *Keyring) Open(runID, name string, envelope []byte) ([]byte, error) {
	const head = 8 + keyIDLen
	if len(envelope) < head || !bytes.Equal(envelope[:8], storedHeader) {
		return nil, ErrProtected
	}
	id := string(envelope[8:head])
	r.mu.RLock()
	defer r.mu.RUnlock()
	key, ok := r.keys[id]
	if r.closed || !ok {
		return nil, ErrProtected
	}
	return OpenStored(key, runID, name, envelope)
}

// Retire removes a historical key. The active key cannot be retired.
func (r *Keyring) Retire(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || id == r.current {
		return ErrProtected
	}
	key, ok := r.keys[id]
	if !ok {
		return ErrProtected
	}
	clear(key)
	delete(r.keys, id)
	return nil
}

// Close clears the in-memory copies. It does not delete external key backups.
func (r *Keyring) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, key := range r.keys {
		clear(key)
		delete(r.keys, id)
	}
	r.current = ""
	r.closed = true
}
