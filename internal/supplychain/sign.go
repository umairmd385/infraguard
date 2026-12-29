package supplychain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// SignatureVersion identifies the detached signature bundle schema.
const SignatureVersion = "ig-sig-1"

// ErrSignature reports an invalid or unverified artifact signature.
var ErrSignature = errors.New("signature verification failed")

// SignatureBundle is a detached Ed25519 signature over an artifact digest.
type SignatureBundle struct {
	Version      string `json:"version"`
	Algorithm    string `json:"algorithm"`
	ArtifactName string `json:"artifact_name"`
	SHA256       string `json:"sha256"`
	PublicKeyHex string `json:"public_key_hex"`
	SignatureHex string `json:"signature_hex"`
	SignedAt     string `json:"signed_at"`
}

// GenerateKeypair creates a hex-encoded Ed25519 public/private keypair.
func GenerateKeypair() (pubHex, privHex string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(pub), hex.EncodeToString(priv), nil
}

func signingMessage(artifactName, sha256Hex string) []byte {
	return []byte(SignatureVersion + "\n" + artifactName + "\n" + sha256Hex + "\n")
}

// signingKey accepts a hex-encoded Ed25519 seed or a consistent private key.
func signingKey(keyHex string) (ed25519.PrivateKey, error) {
	raw, err := hex.DecodeString(keyHex)
	if err != nil || (len(raw) != ed25519.SeedSize && len(raw) != ed25519.PrivateKeySize) {
		return nil, errors.New("invalid Ed25519 private key")
	}
	key := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
	if len(raw) == ed25519.PrivateKeySize && !bytes.Equal(raw, key) {
		return nil, errors.New("inconsistent Ed25519 private key")
	}
	return key, nil
}

// requireEOF rejects a second JSON value and malformed trailing data.
func requireEOF(dec *json.Decoder) error {
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

// decodeReceipt rejects duplicate fields as well as unknown fields and trailing
// data. Receipt schemas contain only scalar fields.
func decodeReceipt(raw []byte, dst any) error {
	keys := json.NewDecoder(bytes.NewReader(raw))
	token, err := keys.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("expected JSON object")
	}
	seen := map[string]bool{}
	for keys.More() {
		token, err := keys.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return errors.New("invalid JSON field")
		}
		name = strings.ToLower(name)
		if seen[name] {
			return errors.New("duplicate JSON field")
		}
		seen[name] = true
		var value json.RawMessage
		if err := keys.Decode(&value); err != nil {
			return err
		}
	}
	if _, err := keys.Token(); err != nil {
		return err
	}
	if err := requireEOF(keys); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// SignBytes creates a detached Ed25519 signature over data.
func SignBytes(artifactName string, data []byte, privHex string, now time.Time) (SignatureBundle, error) {
	if artifactName == "" {
		return SignatureBundle{}, fmt.Errorf("%w: artifact name is required", ErrSignature)
	}
	priv, err := signingKey(privHex)
	if err != nil {
		return SignatureBundle{}, fmt.Errorf("%w: invalid Ed25519 private key", ErrSignature)
	}
	pub := priv.Public().(ed25519.PublicKey)

	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(priv, signingMessage(artifactName, sumHex))

	return SignatureBundle{
		Version:      SignatureVersion,
		Algorithm:    "ed25519-sha256",
		ArtifactName: artifactName,
		SHA256:       sumHex,
		PublicKeyHex: hex.EncodeToString(pub),
		SignatureHex: hex.EncodeToString(sig),
		SignedAt:     now.UTC().Format(time.RFC3339),
	}, nil
}

// VerifyBytes checks both the SHA-256 digest of data and the Ed25519 signature.
func VerifyBytes(data []byte, b SignatureBundle) error {
	if b.Version != SignatureVersion || b.Algorithm != "ed25519-sha256" || b.ArtifactName == "" {
		return fmt.Errorf("%w: unsupported signature header", ErrSignature)
	}
	pubRaw, err := hex.DecodeString(b.PublicKeyHex)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid public key", ErrSignature)
	}
	sigRaw, err := hex.DecodeString(b.SignatureHex)
	if err != nil || len(sigRaw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature bytes", ErrSignature)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != b.SHA256 {
		return fmt.Errorf("%w: artifact digest mismatch", ErrSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), signingMessage(b.ArtifactName, b.SHA256), sigRaw) {
		return fmt.Errorf("%w: Ed25519 verification failed", ErrSignature)
	}
	return nil
}

// VerifyBytesWithKey authenticates an artifact against an independently pinned
// publisher key and expected name. A key embedded in a bundle is not a trust anchor.
func VerifyBytesWithKey(name string, data []byte, b SignatureBundle, trustedKeyHex string) error {
	trusted, err := hex.DecodeString(trustedKeyHex)
	if err != nil || len(trusted) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid trusted public key", ErrSignature)
	}
	signer, err := hex.DecodeString(b.PublicKeyHex)
	if err != nil || !bytes.Equal(trusted, signer) || b.ArtifactName != name {
		return fmt.Errorf("%w: unexpected signer or artifact name", ErrSignature)
	}
	return VerifyBytes(data, b)
}

// ParseSignature strictly decodes a detached signature JSON document.
func ParseSignature(raw []byte) (SignatureBundle, error) {
	var b SignatureBundle
	if err := decodeReceipt(raw, &b); err != nil {
		return SignatureBundle{}, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return b, nil
}
