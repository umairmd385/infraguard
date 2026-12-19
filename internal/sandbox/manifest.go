// Package sandbox implements the M3-S OS-enforced external scanner containment
// and reviewed manifest verification (ADR-0003, SCANNER-ADAPTER-SPEC).
package sandbox

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed manifest.json
var embeddedManifestJSON []byte

const (
	// maxBinarySize bounds verified scanner binary size during hashing.
	maxBinarySize = 256 << 20
)

var (
	// ErrManifest reports invalid or violated manifest definitions.
	ErrManifest = errors.New("invalid scanner manifest")
	// ErrTampered reports binary verification failure (digest, permissions, symlink).
	ErrTampered = errors.New("scanner binary verification failed")
	// ErrInjection reports unsafe command arguments or environment overrides.
	ErrInjection = errors.New("unsafe scanner argument or environment")
	// ErrUnsupportedPlatform reports sandbox execution requested outside Linux.
	ErrUnsupportedPlatform = errors.New("scanner sandbox requires Linux namespaces")
	// ErrOutputLimit reports stdout/stderr exceeding resource limits.
	ErrOutputLimit = errors.New("scanner output exceeded resource limit")
)

var (
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	platformRe  = regexp.MustCompile(`^linux/(amd64|arm64)$`)
)

// Manifest is the reviewed, compile-time embedded external tool inventory.
type Manifest struct {
	Schema  int     `json:"schema"`
	Entries []Entry `json:"entries"`
}

// Entry describes one reviewed external scanner binary version.
type Entry struct {
	Name               string `json:"name"`
	Version            string `json:"version"`
	Class              string `json:"class"` // offline, passive, or active (M4-S)
	Platform           string `json:"platform"`
	SHA256             string `json:"sha256"`
	SourceURL          string `json:"source_url"`
	VerificationMethod string `json:"verification_method"` // upstream-signature, signed-checksum, tls-download-only
	License            string `json:"license"`
	Reviewer           string `json:"reviewer"`
	ReviewedDate       string `json:"reviewed_date"`
}

// EmbeddedManifest parses and validates the embedded binary manifest.
func EmbeddedManifest() (Manifest, error) {
	return ParseManifest(embeddedManifestJSON)
}

// ParseManifest decodes and validates manifest JSON strictly.
func ParseManifest(raw []byte) (Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if dec.More() {
		return Manifest{}, fmt.Errorf("%w: trailing JSON data", ErrManifest)
	}
	if m.Schema != 1 {
		return Manifest{}, fmt.Errorf("%w: unsupported schema %d", ErrManifest, m.Schema)
	}
	seen := make(map[string]bool, len(m.Entries))
	for _, e := range m.Entries {
		if err := validateEntry(e); err != nil {
			return Manifest{}, err
		}
		key := e.Name + "@" + e.Platform
		if seen[key] {
			return Manifest{}, fmt.Errorf("%w: duplicate entry %s", ErrManifest, key)
		}
		seen[key] = true
	}
	return m, nil
}

func validateEntry(e Entry) error {
	switch {
	case !nameRe.MatchString(e.Name):
		return fmt.Errorf("%w: invalid entry name %q", ErrManifest, e.Name)
	case strings.TrimSpace(e.Version) == "" || len(e.Version) > 64:
		return fmt.Errorf("%w: invalid version for %s", ErrManifest, e.Name)
	case e.Class != "offline" && e.Class != "passive" && e.Class != "active":
		return fmt.Errorf("%w: class %q is not permitted", ErrManifest, e.Class)
	case !platformRe.MatchString(e.Platform):
		return fmt.Errorf("%w: unsupported platform %q", ErrManifest, e.Platform)
	case !sha256HexRe.MatchString(e.SHA256):
		return fmt.Errorf("%w: invalid sha256 for %s", ErrManifest, e.Name)
	case e.VerificationMethod != "upstream-signature" && e.VerificationMethod != "signed-checksum" && e.VerificationMethod != "tls-download-only":
		return fmt.Errorf("%w: invalid verification_method %q", ErrManifest, e.VerificationMethod)
	case strings.TrimSpace(e.License) == "" || strings.TrimSpace(e.Reviewer) == "" || strings.TrimSpace(e.ReviewedDate) == "":
		return fmt.Errorf("%w: missing review/license metadata for %s", ErrManifest, e.Name)
	}
	u, err := url.Parse(e.SourceURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("%w: source_url must be a credential-free https URL for %s", ErrManifest, e.Name)
	}
	return nil
}

// ValidateDataArg rejects argument injection (T05 / S09): data values passed to
// external scanners must never begin with '-' or contain NUL/control characters.
func ValidateDataArg(arg string) error {
	if arg == "" {
		return fmt.Errorf("%w: empty data argument", ErrInjection)
	}
	if strings.HasPrefix(arg, "-") {
		return fmt.Errorf("%w: data argument must not start with '-'", ErrInjection)
	}
	for i := 0; i < len(arg); i++ {
		if arg[i] < 0x20 || arg[i] == 0x7f {
			return fmt.Errorf("%w: control character in argument", ErrInjection)
		}
	}
	return nil
}

// VerifyBinary verifies that hostPath is an absolute, symlink-free, safely owned
// private regular executable matching entry.SHA256, and returns the opened file.
func VerifyBinary(entry Entry, hostPath string) (*os.File, error) {
	if err := validateEntry(entry); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(hostPath) || filepath.Clean(hostPath) != hostPath {
		return nil, fmt.Errorf("%w: binary path must be clean and absolute", ErrTampered)
	}
	f, err := openSafeBinary(hostPath)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBinarySize+1))
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: reading binary: %v", ErrTampered, err)
	}
	if n == 0 || n > maxBinarySize {
		_ = f.Close()
		return nil, fmt.Errorf("%w: binary size out of bounds", ErrTampered)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: rewind binary: %v", ErrTampered, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != entry.SHA256 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: sha256 mismatch", ErrTampered)
	}
	return f, nil
}
