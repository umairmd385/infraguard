//go:build linux

package protection

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/strictjson"
	"golang.org/x/sys/unix"
)

var vaultID = regexp.MustCompile(`^[0-9a-f]{16}$`)

const vaultStateFile = "state.json"

// readableVaultDir opens the held directory itself for flock and fsync.
// OpenDir deliberately returns O_PATH, which supports neither operation.
func readableVaultDir(pathfd int) (int, error) {
	var before, after unix.Stat_t
	if unix.Fstat(pathfd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFDIR ||
		before.Uid != uint32(os.Geteuid()) || before.Mode&0777 != 0700 {
		return -1, ErrVault
	}
	fd, err := unix.Openat(pathfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrVault
	}
	if unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino ||
		after.Uid != uint32(os.Geteuid()) || after.Mode&0777 != 0700 {
		_ = unix.Close(fd)
		return -1, ErrVault
	}
	return fd, nil
}

func lockVault(path string) (int, func(), error) {
	pathfd, err := safefile.OpenDir(path)
	if err != nil {
		return -1, nil, ErrVault
	}
	fd, err := readableVaultDir(pathfd)
	_ = unix.Close(pathfd)
	if err != nil {
		return -1, nil, err
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return -1, nil, ErrVault
	}
	return fd, func() { _ = unix.Flock(fd, unix.LOCK_UN); _ = unix.Close(fd) }, nil
}

func keyName(id string) string { return "key-" + id + ".key" }

func vaultKey(fd int, id string) ([]byte, error) {
	if !vaultID.MatchString(id) {
		return nil, ErrVault
	}
	raw, err := safefile.ReadSecretAt(fd, keyName(id), 256)
	if err != nil {
		return nil, ErrVault
	}
	defer clear(raw)
	key, err := ParseKey(raw)
	if err != nil || KeyID(key) != id {
		clear(key)
		return nil, ErrVault
	}
	return key, nil
}

func readVault(fd int) (VaultState, string, error) {
	raw, err := safefile.ReadSecretAt(fd, vaultStateFile, 8192)
	if err != nil {
		return VaultState{}, "", ErrVault
	}
	defer clear(raw)
	var s VaultState
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !strictjson.Valid(raw) || d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || s.Version != 1 ||
		!vaultID.MatchString(s.Active) || len(s.History)+len(s.Retired) > 31 {
		return VaultState{}, "", ErrVault
	}
	seen := map[string]bool{s.Active: true}
	for _, id := range append(slices.Clone(s.History), s.Retired...) {
		if !vaultID.MatchString(id) || seen[id] {
			return VaultState{}, "", ErrVault
		}
		seen[id] = true
	}
	sum := sha256.Sum256(raw)
	return s, hex.EncodeToString(sum[:]), nil
}

var syncVaultDir = unix.Fsync

// publishVaultFile syncs a private temporary file before atomic publication.
// Keys are never replaced. Metadata replacement is serialized by the lock.
func publishVaultFile(fd int, name string, data []byte, replace bool) error {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return ErrVault
	}
	tmp := ".pending-" + hex.EncodeToString(random[:])
	n, err := unix.Openat(fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrVault
	}
	defer func() { _ = unix.Unlinkat(fd, tmp, 0) }()
	f := os.NewFile(uintptr(n), tmp)
	if f == nil {
		_ = unix.Close(n)
		return ErrVault
	}
	if err = f.Chmod(0600); err == nil {
		var written int
		written, err = f.Write(data)
		if written != len(data) && err == nil {
			err = ErrVault
		}
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return ErrVault
	}
	if replace {
		err = unix.Renameat(fd, tmp, fd, name)
	} else {
		err = unix.Renameat2(fd, tmp, fd, name, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return ErrVault
	}
	if syncVaultDir(fd) != nil {
		// The new name may already be visible. Retain it for recovery.
		return errors.Join(ErrVault, ErrVaultPublicationUncertain)
	}
	return nil
}

func saveVault(fd int, state VaultState, replace bool) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return ErrVault
	}
	return publishVaultFile(fd, vaultStateFile, raw, replace)
}

// InitializeVault creates a new key and metadata in an existing private directory.
func InitializeVault(path string) error { return changeVault(path, "init", "") }
func RotateVault(path string) error     { return changeVault(path, "rotate", "") }

// RetireVault disables selection without deleting key material.
func RetireVault(path, id string) error { return changeVault(path, "retire", id) }

// RecoverVault re-enables a retained or interrupted-rotation key for reads.
func RecoverVault(path, id string) error { return changeVault(path, "recover", id) }

func changeVault(path, op, id string) error {
	fd, unlock, err := lockVault(path)
	if err != nil {
		return err
	}
	defer unlock()
	var state VaultState
	if op == "init" {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, vaultStateFile, &st, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
			return ErrVault
		}
		state = VaultState{Version: 1, History: []string{}, Retired: []string{}}
	} else {
		state, _, err = readVault(fd)
		if err != nil {
			return err
		}
	}
	switch op {
	case "init", "rotate":
		if len(state.History)+len(state.Retired) >= 31 {
			return ErrVault
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return ErrVault
		}
		defer clear(key)
		next := KeyID(key)
		raw := []byte(hex.EncodeToString(key) + "\n")
		defer clear(raw)
		if err := publishVaultFile(fd, keyName(next), raw, false); err != nil {
			return err
		}
		if state.Active != "" {
			state.History = append(state.History, state.Active)
		}
		state.Active = next
	case "retire":
		if !vaultID.MatchString(id) || !slices.Contains(state.History, id) {
			return ErrVault
		}
		state.History = slices.DeleteFunc(state.History, func(s string) bool { return s == id })
		state.Retired = append(state.Retired, id)
	case "recover":
		if !vaultID.MatchString(id) || id == state.Active || slices.Contains(state.History, id) {
			return ErrVault
		}
		key, err := vaultKey(fd, id)
		if err != nil {
			return err
		}
		clear(key)
		state.Retired = slices.DeleteFunc(state.Retired, func(s string) bool { return s == id })
		if len(state.History)+len(state.Retired) >= 31 {
			return ErrVault
		}
		state.History = append(state.History, id)
	default:
		return ErrVault
	}
	return saveVault(fd, state, op != "init")
}

// VaultStatus returns public identifiers. No keys are exported.
func VaultStatus(path string) (VaultState, error) {
	fd, unlock, err := lockVault(path)
	if err != nil {
		return VaultState{}, err
	}
	defer unlock()
	s, _, err := readVault(fd)
	return s, err
}

// InspectVault identifies interrupted publications without deleting anything.
func InspectVault(path string) (VaultInventory, error) {
	fd, unlock, err := lockVault(path)
	if err != nil {
		return VaultInventory{}, err
	}
	defer unlock()
	state, _, err := readVault(fd)
	if err != nil {
		return VaultInventory{}, err
	}
	dup, err := unix.Dup(fd)
	if err != nil {
		return VaultInventory{}, ErrVault
	}
	f := os.NewFile(uintptr(dup), "vault")
	if f == nil {
		_ = unix.Close(dup)
		return VaultInventory{}, ErrVault
	}
	names, readErr := f.Readdirnames(1025)
	_ = f.Close()
	if readErr != nil && readErr != io.EOF || len(names) > 1024 {
		return VaultInventory{}, ErrVault
	}
	r := VaultInventory{State: state, OrphanIDs: []string{}}
	for _, name := range names {
		if strings.HasPrefix(name, ".pending-") {
			r.PendingFiles++
			continue
		}
		if !strings.HasPrefix(name, "key-") || !strings.HasSuffix(name, ".key") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "key-"), ".key")
		if !vaultID.MatchString(id) {
			continue
		}
		key, err := vaultKey(fd, id)
		if err != nil {
			return VaultInventory{}, ErrVault
		}
		clear(key)
		if id != state.Active && !slices.Contains(state.History, id) && !slices.Contains(state.Retired, id) {
			r.OrphanIDs = append(r.OrphanIDs, id)
		}
	}
	slices.Sort(r.OrphanIDs)
	return r, nil
}

// SelectVault binds the active key to the metadata read under lock.
func SelectVault(path string) (VaultSelection, error) {
	fd, unlock, err := lockVault(path)
	if err != nil {
		return VaultSelection{}, err
	}
	defer unlock()
	s, hash, err := readVault(fd)
	if err != nil {
		return VaultSelection{}, err
	}
	key, err := vaultKey(fd, s.Active)
	if err != nil {
		return VaultSelection{}, err
	}
	base, err := safefile.Absolute(path)
	if err != nil {
		clear(key)
		return VaultSelection{}, ErrVault
	}
	return VaultSelection{Key: key, KeyFile: filepath.Join(base, keyName(s.Active)),
		StateFile: filepath.Join(base, vaultStateFile), StateSHA256: hash}, nil
}

// VaultKeys loads only active and retained historical keys. Clear all on return.
func VaultKeys(path string) ([][]byte, error) {
	fd, unlock, err := lockVault(path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, _, err := readVault(fd)
	if err != nil {
		return nil, err
	}
	var keys [][]byte
	for _, id := range append([]string{s.Active}, s.History...) {
		key, err := vaultKey(fd, id)
		if err != nil {
			for _, k := range keys {
				clear(k)
			}
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func VaultKeyID(envelope []byte) (string, error) {
	if len(envelope) < 8+keyIDLen || !slices.Equal(envelope[:8], storedHeader) {
		return "", ErrVault
	}
	id := string(envelope[8 : 8+keyIDLen])
	if !vaultID.MatchString(id) {
		return "", ErrVault
	}
	return id, nil
}
