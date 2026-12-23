// Package sandbox implements the M3-S OS-enforced external scanner containment
// and reviewed manifest verification (ADR-0003, SCANNER-ADAPTER-SPEC).
package sandbox

import (
	"bytes"
	"crypto/ed25519"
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
	"runtime"
	"slices"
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
	// ErrUnrecorded reports a start that could not be put on record first.
	ErrUnrecorded = errors.New("scanner start could not be recorded")
	// ErrCanary reports that containment could not be proven before a scanner ran.
	ErrCanary = errors.New("sandbox canary could not prove containment")
	// ErrRoot reports a refusal to run external scanners as root.
	ErrRoot = errors.New("external scanners are refused when InfraGuard runs as root")
)

var defaultSearchDirs = []string{"/usr/local/bin", "/usr/bin"}

var (
	sha256HexRe             = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nameRe                  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	platformRe              = regexp.MustCompile(`^linux/(amd64|arm64)$`)
	allowedManifestLicenses = []string{"Apache-2.0", "MIT", "BSD-3-Clause", "BSD-2-Clause", "ISC", "MIT AND Apache-2.0"}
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
	UpstreamTag        string `json:"upstream_tag,omitempty"`
	Class              string `json:"class"` // offline, passive, or active (M4-S)
	Platform           string `json:"platform"`
	SHA256             string `json:"sha256"`
	SourceURL          string `json:"source_url"`
	VerificationMethod string `json:"verification_method"` // upstream-signature, signed-checksum, tls-download-only
	License            string `json:"license"`
	Reviewer           string `json:"reviewer"`
	ReviewedDate       string `json:"reviewed_date"`
	Enabled            bool   `json:"enabled,omitempty"`
	// Optional marks a scanner the user installs for one check: its absence is
	// no fault of the host. A file that differs still is.
	Optional bool `json:"optional,omitempty"`
}

// VerifyManifestSignature enforces Ed25519 authenticity over raw manifest JSON
// before trust decisions are made (`SEC-REV-02`).
func VerifyManifestSignature(rawManifest []byte, pubHex, sigHex string) error {
	if _, err := ParseManifest(rawManifest); err != nil {
		return err
	}
	pubRaw, err := hex.DecodeString(pubHex)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid manifest public key", ErrTampered)
	}
	sigRaw, err := hex.DecodeString(sigHex)
	if err != nil || len(sigRaw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid manifest signature", ErrTampered)
	}
	sum := sha256.Sum256(rawManifest)
	msg := append([]byte("ig-manifest-v1\n"), hex.EncodeToString(sum[:])...)
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), msg, sigRaw) {
		return fmt.Errorf("%w: manifest Ed25519 verification failed", ErrTampered)
	}
	return nil
}

// SignManifest creates an Ed25519 signature over canonical SHA-256 of rawManifest.
func SignManifest(rawManifest []byte, privHex string) (pubHex, sigHex string, err error) {
	if _, err := ParseManifest(rawManifest); err != nil {
		return "", "", err
	}
	privRaw, err := hex.DecodeString(privHex)
	if err != nil || len(privRaw) != ed25519.PrivateKeySize {
		return "", "", fmt.Errorf("%w: invalid manifest private key", ErrTampered)
	}
	priv := ed25519.PrivateKey(privRaw)
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(rawManifest)
	msg := append([]byte("ig-manifest-v1\n"), hex.EncodeToString(sum[:])...)
	return hex.EncodeToString(pub), hex.EncodeToString(ed25519.Sign(priv, msg)), nil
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
	case !slices.Contains(allowedManifestLicenses, e.License) || strings.TrimSpace(e.Reviewer) == "" || strings.TrimSpace(e.ReviewedDate) == "":
		return fmt.Errorf("%w: unapproved license or missing review metadata for %s (%q)", ErrManifest, e.Name, e.License)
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

// LookupVerifiedBinary resolves tool from a manifest only when explicitly enabled
// and verified on disk without consulting $PATH. Returns reason "enabled",
// "binary_disabled", or "binary_unavailable".
func LookupVerifiedBinary(m Manifest, tool, class string, searchDirs []string) (Entry, string, string) {
	plat := runtime.GOOS + "/" + runtime.GOARCH
	if len(searchDirs) == 0 {
		searchDirs = defaultSearchDirs
	}
	foundDisabled := false
	for _, e := range m.Entries {
		if e.Name != tool || e.Platform != plat || e.Class != class {
			continue
		}
		if !e.Enabled {
			foundDisabled = true
			continue
		}
		for _, dir := range searchDirs {
			candidate := filepath.Join(dir, tool)
			if f, err := VerifyBinary(e, candidate); err == nil {
				_ = f.Close()
				return e, candidate, "enabled"
			}
		}
	}
	if foundDisabled {
		return Entry{}, "", "binary_disabled"
	}
	return Entry{}, "", "binary_unavailable"
}

// Health is what one manifest entry's binary looks like on this host.
type Health struct {
	Entry  Entry
	Status string // "ok", "missing" or "mismatch"
	Detail string // why a mismatch
}

// Inspect verifies the binary of every entry for this platform, with the same
// search order and checks as LookupVerifiedBinary. Nothing is executed.
func Inspect(m Manifest, searchDirs []string) []Health {
	if len(searchDirs) == 0 {
		searchDirs = defaultSearchDirs
	}
	var out []Health
	for _, e := range m.Entries {
		if e.Platform != runtime.GOOS+"/"+runtime.GOARCH {
			continue
		}
		h := Health{Entry: e, Status: "missing"}
		for _, dir := range searchDirs {
			candidate := filepath.Join(dir, e.Name)
			if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
				continue
			}
			f, err := VerifyBinary(e, candidate)
			if err != nil {
				h.Status, h.Detail = "mismatch", err.Error()
				continue
			}
			_ = f.Close()
			h.Status, h.Detail = "ok", ""
			break
		}
		out = append(out, h)
	}
	return out
}
