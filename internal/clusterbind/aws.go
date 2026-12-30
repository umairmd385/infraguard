package clusterbind

import (
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/safefile"
)

// AWSBinding is an immutable value once loaded. Never log its keys.
type AWSBinding struct {
	Account, CallerARN                         string
	Regions                                    []string
	AccessKeyID, SecretAccessKey, SessionToken string
	ExpiresAt                                  time.Time
}

// Secret names a secret file and its digest, for the authorization watcher.
type Secret struct{ Path, Digest string }

type awsDocument struct {
	Version            int      `json:"version"`
	Account            string   `json:"account"`
	CallerARN          string   `json:"caller_arn"`
	Regions            []string `json:"regions"`
	AccessKeyID        string   `json:"access_key_id"`
	SecretFile         string   `json:"secret_file"`
	SecretSHA256       string   `json:"secret_sha256"`
	SessionTokenFile   string   `json:"session_token_file"`
	SessionTokenSHA256 string   `json:"session_token_sha256"`
	SessionExpiresAt   string   `json:"session_expires_at"`
}

var (
	awsAccount = regexp.MustCompile(`^[0-9]{12}$`)
	// Commercial partition only: its endpoints end in amazonaws.com.
	awsRegion = regexp.MustCompile(`^(af|ap|ca|eu|il|me|mx|sa|us)-(north|south|east|west|central|northeast|northwest|southeast|southwest)-[1-9]$`)
	awsKeyID  = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
)

const maxRegions = 40

// LoadAWS verifies the grant's digest before reading any key. There is no other
// source of credentials: no environment, profile, metadata service or process.
func LoadAWS(path, expected string) (AWSBinding, []Secret, error) {
	return loadAWS(path, expected, safefile.Read, safefile.ReadSecret)
}

func loadAWS(path, expected string, read, readSecret func(string, int64) ([]byte, error)) (AWSBinding, []Secret, error) {
	var zero AWSBinding
	refuse := func(msg string) (AWSBinding, []Secret, error) { return zero, nil, errors.New(msg) }
	raw, err := read(path, maxBinding)
	if err != nil || len(expected) != 64 || hash(raw) != expected {
		return refuse("connection binding is unreadable or does not match grant")
	}
	var doc awsDocument
	if err := strict(raw, &doc, "version", "account", "caller_arn", "regions", "access_key_id",
		"secret_file", "secret_sha256", "session_token_file", "session_token_sha256", "session_expires_at"); err != nil {
		return zero, nil, err
	}
	arn := strings.SplitN(doc.CallerARN, ":", 6)
	if doc.Version != 1 || !awsAccount.MatchString(doc.Account) || len(doc.CallerARN) > 2048 || len(arn) != 6 ||
		arn[0] != "arn" || arn[1] != "aws" || arn[4] != doc.Account || strings.ContainsAny(doc.CallerARN, " \r\n\t\x00<>&") ||
		!awsKeyID.MatchString(doc.AccessKeyID) {
		return refuse("invalid connection identity")
	}
	if len(doc.Regions) == 0 || len(doc.Regions) > maxRegions {
		return refuse("connection requires 1 to 40 approved regions")
	}
	for i, r := range doc.Regions {
		if !awsRegion.MatchString(r) || slices.Contains(doc.Regions[:i], r) {
			return refuse("regions must be distinct commercial AWS regions")
		}
	}
	var secrets []Secret
	secret := func(name, digest string) (string, bool) {
		if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
			return "", false
		}
		full, err := safefile.Absolute(path[:strings.LastIndex(path, "/")+1] + name)
		if err != nil {
			return "", false
		}
		body, err := readSecret(full, 64<<10)
		value := strings.TrimSpace(string(body))
		if err != nil || hash(body) != digest || value == "" || strings.ContainsAny(value, " \t\r\n\x00") {
			return "", false
		}
		secrets = append(secrets, Secret{full, digest})
		return value, true
	}
	b := AWSBinding{Account: doc.Account, CallerARN: doc.CallerARN, Regions: doc.Regions, AccessKeyID: doc.AccessKeyID}
	var ok bool
	if b.SecretAccessKey, ok = secret(doc.SecretFile, doc.SecretSHA256); !ok {
		return refuse("secret key file is unreadable or does not match binding")
	}
	if strings.HasPrefix(doc.AccessKeyID, "ASIA") && doc.SessionTokenFile == "" {
		return refuse("temporary credentials require a session token and expiry")
	}
	if doc.SessionTokenFile != "" || doc.SessionTokenSHA256 != "" || doc.SessionExpiresAt != "" {
		expiry, err := time.Parse(time.RFC3339, doc.SessionExpiresAt)
		if err != nil || expiry.UTC().Format(time.RFC3339) != doc.SessionExpiresAt || !time.Now().Before(expiry) {
			return refuse("session expiry must be a UTC RFC3339 timestamp")
		}
		b.ExpiresAt = expiry
		if b.SessionToken, ok = secret(doc.SessionTokenFile, doc.SessionTokenSHA256); !ok {
			return refuse("session token file is unreadable or does not match binding")
		}
	}
	return b, secrets, nil
}
