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

// SignBytes creates a detached Ed25519 signature over data.
func SignBytes(artifactName string, data []byte, privHex string, now time.Time) (SignatureBundle, error) {
	if artifactName == "" {
		return SignatureBundle{}, fmt.Errorf("%w: artifact name is required", ErrSignature)
	}
	privRaw, err := hex.DecodeString(privHex)
	if err != nil || len(privRaw) != ed25519.PrivateKeySize {
		return SignatureBundle{}, fmt.Errorf("%w: invalid Ed25519 private key", ErrSignature)
	}
	priv := ed25519.PrivateKey(privRaw)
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

// ParseSignature strictly decodes a detached signature JSON document.
func ParseSignature(raw []byte) (SignatureBundle, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b SignatureBundle
	if err := dec.Decode(&b); err != nil {
		return SignatureBundle{}, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	if dec.More() {
		return SignatureBundle{}, fmt.Errorf("%w: trailing JSON data", ErrSignature)
	}
	return b, nil
}
