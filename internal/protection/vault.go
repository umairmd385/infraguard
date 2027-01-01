package protection

import (
	"bytes"
	"crypto/subtle"
	"errors"
)

// VaultState contains identifiers only. Retired keys remain on disk for recovery.
type VaultState struct {
	Version int      `json:"version"`
	Active  string   `json:"active"`
	History []string `json:"history"`
	Retired []string `json:"retired"`
}

var ErrVault = errors.New("key vault unavailable, invalid, or busy")

// ErrVaultPublicationUncertain means a rename succeeded but directory sync
// failed. Inspect the vault before retrying a change.
var ErrVaultPublicationUncertain = errors.New("vault publication durability uncertain")

// VaultSelection binds an active key to the exact metadata read under lock.
// Callers must clear Key after use.
type VaultSelection struct {
	Key         []byte
	KeyFile     string
	StateFile   string
	StateSHA256 string
}

type VaultInventory struct {
	State        VaultState `json:"state"`
	OrphanIDs    []string   `json:"orphan_ids"`
	PendingFiles int        `json:"pending_files"`
}

// SelectStoredKey chooses exactly the key named by the envelope. Authentication
// remains the responsibility of OpenStored. No trial decryption is performed.
func SelectStoredKey(envelope []byte, keys ...[]byte) ([]byte, error) {
	const head = 8 + keyIDLen
	if len(envelope) < head || !bytes.Equal(envelope[:8], storedHeader) {
		return nil, ErrProtected
	}
	for _, key := range keys {
		if len(key) == 32 && subtle.ConstantTimeCompare(envelope[8:head], []byte(KeyID(key))) == 1 {
			return key, nil
		}
	}
	return nil, ErrProtected
}
