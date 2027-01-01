package supplychain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/protection"
	"github.com/umairmd385/infraguard/internal/store"
)

// AnchorVersion identifies the external audit-ledger anchor receipt schema.
const AnchorVersion = "ig-anchor-1"

// ErrAnchor reports an invalid or tampered audit-ledger anchor verification.
var ErrAnchor = errors.New("audit anchor verification failed")

// AnchorReceipt binds an external root digest (and optional Ed25519 signature)
// to a specific run's audit ledger and published report so full-directory
// rewrites on local disk become detectable when the receipt is held externally.
type AnchorReceipt struct {
	Version       string `json:"version"`
	RunID         string `json:"run_id"`
	AuditRecords  int    `json:"audit_records"`
	AuditSHA256   string `json:"audit_sha256"`
	AuditTailHash string `json:"audit_tail_hash"`
	ReportSHA256  string `json:"report_sha256"`
	RootDigest    string `json:"root_digest"`
	AnchoredAt    string `json:"anchored_at"`
	PublicKeyHex  string `json:"public_key_hex,omitempty"`
	SignatureHex  string `json:"signature_hex,omitempty"`
}

func computeRootDigest(runID, auditSHA, tailHash, reportSHA string) string {
	h := sha256.New()
	for _, f := range []string{AnchorVersion, runID, auditSHA, tailHash, reportSHA} {
		h.Write([]byte(f))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ComputeAuditAnchor verifies audit.jsonl and report.json bytes and constructs an AnchorReceipt.
func ComputeAuditAnchor(runID string, auditRaw, reportRaw []byte, now time.Time, keys ...[]byte) (AnchorReceipt, error) {
	summary, err := audit.Verify(bytes.NewReader(auditRaw))
	if err != nil {
		return AnchorReceipt{}, fmt.Errorf("%w: audit ledger invalid: %v", ErrAnchor, err)
	}
	if summary.RunID != runID {
		return AnchorReceipt{}, fmt.Errorf("%w: run ID mismatch (%q != %q)", ErrAnchor, summary.RunID, runID)
	}
	if !summary.Ended || summary.Published == "" {
		return AnchorReceipt{}, fmt.Errorf("%w: audit ledger is not durably finalized", ErrAnchor)
	}
	plain := reportRaw
	if bytes.HasPrefix(reportRaw, []byte("IGPROT")) {
		key, keyErr := protection.SelectStoredKey(reportRaw, keys...)
		if keyErr != nil {
			return AnchorReceipt{}, fmt.Errorf("%w: confidential report requires the correct key", ErrAnchor)
		}
		plain, err = protection.OpenStored(key, runID, "report.json", reportRaw)
		if err != nil {
			return AnchorReceipt{}, fmt.Errorf("%w: confidential report requires the correct key", ErrAnchor)
		}
		defer clear(plain)
	}
	rep, err := findings.Decode(plain)
	if err != nil {
		return AnchorReceipt{}, fmt.Errorf("%w: report invalid: %v", ErrAnchor, err)
	}
	if rep.RunID != runID {
		return AnchorReceipt{}, fmt.Errorf("%w: report run ID mismatch", ErrAnchor)
	}
	reportSHA := sha256Hex(reportRaw)
	if reportSHA != summary.Published {
		return AnchorReceipt{}, fmt.Errorf("%w: report digest does not match ledger publication", ErrAnchor)
	}
	auditSHA := sha256Hex(auditRaw)
	rootDigest := computeRootDigest(runID, auditSHA, summary.Head, reportSHA)
	return AnchorReceipt{
		Version:       AnchorVersion,
		RunID:         runID,
		AuditRecords:  summary.Records,
		AuditSHA256:   auditSHA,
		AuditTailHash: summary.Head,
		ReportSHA256:  reportSHA,
		RootDigest:    rootDigest,
		AnchoredAt:    now.UTC().Format(time.RFC3339),
	}, nil
}

// SignAnchor signs an AnchorReceipt with an Ed25519 private key.
func SignAnchor(r AnchorReceipt, privHex string) (AnchorReceipt, error) {
	if r.Version != AnchorVersion || r.RootDigest == "" {
		return AnchorReceipt{}, fmt.Errorf("%w: invalid anchor receipt", ErrAnchor)
	}
	priv, err := signingKey(privHex)
	if err != nil {
		return AnchorReceipt{}, fmt.Errorf("%w: invalid Ed25519 private key", ErrAnchor)
	}
	pub := priv.Public().(ed25519.PublicKey)
	r.PublicKeyHex = hex.EncodeToString(pub)
	r.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, []byte(r.RootDigest)))
	return r, nil
}

// CheckAnchorSigner requires a signed receipt from an independently trusted key.
// Signature validity is checked separately by VerifyAnchorBytes.
func CheckAnchorSigner(r AnchorReceipt, trustedKeyHex string) error {
	key, err := hex.DecodeString(trustedKeyHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid trusted Ed25519 public key", ErrAnchor)
	}
	signer, err := hex.DecodeString(r.PublicKeyHex)
	if err != nil || len(signer) != ed25519.PublicKeySize || r.SignatureHex == "" || subtle.ConstantTimeCompare(key, signer) != 1 {
		return fmt.Errorf("%w: receipt is not signed by the trusted key", ErrAnchor)
	}
	return nil
}

// VerifyAnchorBytes checks that auditRaw and reportRaw produce the exact
// cryptographic state pinned in receipt (and verifies the Ed25519 signature if present).
func VerifyAnchorBytes(runID string, auditRaw, reportRaw []byte, receipt AnchorReceipt, keys ...[]byte) error {
	if receipt.Version != AnchorVersion {
		return fmt.Errorf("%w: unsupported anchor version %q", ErrAnchor, receipt.Version)
	}
	if receipt.PublicKeyHex != "" || receipt.SignatureHex != "" {
		pubRaw, err := hex.DecodeString(receipt.PublicKeyHex)
		if err != nil || len(pubRaw) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: invalid anchor public key", ErrAnchor)
		}
		sigRaw, err := hex.DecodeString(receipt.SignatureHex)
		if err != nil || len(sigRaw) != ed25519.SignatureSize {
			return fmt.Errorf("%w: invalid anchor signature", ErrAnchor)
		}
		if !ed25519.Verify(ed25519.PublicKey(pubRaw), []byte(receipt.RootDigest), sigRaw) {
			return fmt.Errorf("%w: anchor signature verification failed", ErrAnchor)
		}
	}
	expectedRoot := computeRootDigest(receipt.RunID, receipt.AuditSHA256, receipt.AuditTailHash, receipt.ReportSHA256)
	if subtle.ConstantTimeCompare([]byte(expectedRoot), []byte(receipt.RootDigest)) != 1 {
		return fmt.Errorf("%w: anchor root digest internally inconsistent", ErrAnchor)
	}
	cur, err := ComputeAuditAnchor(runID, auditRaw, reportRaw, time.Time{}, keys...)
	if err != nil {
		return err
	}
	if cur.RunID != receipt.RunID ||
		cur.AuditRecords != receipt.AuditRecords ||
		subtle.ConstantTimeCompare([]byte(cur.AuditSHA256), []byte(receipt.AuditSHA256)) != 1 ||
		subtle.ConstantTimeCompare([]byte(cur.AuditTailHash), []byte(receipt.AuditTailHash)) != 1 ||
		subtle.ConstantTimeCompare([]byte(cur.ReportSHA256), []byte(receipt.ReportSHA256)) != 1 ||
		subtle.ConstantTimeCompare([]byte(cur.RootDigest), []byte(receipt.RootDigest)) != 1 {
		return fmt.Errorf("%w: run artifacts do not match external anchor receipt", ErrAnchor)
	}
	return nil
}

func inspectAndReadRun(root, runID string, keys ...[]byte) (auditRaw, reportRaw []byte, err error) {
	res, err := store.InspectWithKeys(root, runID, keys...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrAnchor, err)
	}
	if !res.Published {
		return nil, nil, fmt.Errorf("%w: run is not verified published (%s)", ErrAnchor, res.Reason)
	}
	return res.LedgerRaw, res.ReportRaw, nil
}

// CreateAnchor inspects an immutable run directory via store.Inspect and
// returns its AnchorReceipt.
func CreateAnchor(root, runID string, now time.Time, keys ...[]byte) (AnchorReceipt, error) {
	auditRaw, reportRaw, err := inspectAndReadRun(root, runID, keys...)
	if err != nil {
		return AnchorReceipt{}, err
	}
	return ComputeAuditAnchor(runID, auditRaw, reportRaw, now, keys...)
}

// VerifyAnchorAgainstRun verifies a run directory via store.Inspect and matches
// it against an externally held AnchorReceipt.
func VerifyAnchorAgainstRun(root, runID string, receipt AnchorReceipt, keys ...[]byte) error {
	auditRaw, reportRaw, err := inspectAndReadRun(root, runID, keys...)
	if err != nil {
		return err
	}
	return VerifyAnchorBytes(runID, auditRaw, reportRaw, receipt, keys...)
}

// ParseAnchor strictly decodes an ig-anchor-1 JSON receipt.
func ParseAnchor(raw []byte) (AnchorReceipt, error) {
	var r AnchorReceipt
	if err := decodeReceipt(raw, &r); err != nil {
		return AnchorReceipt{}, fmt.Errorf("%w: %v", ErrAnchor, err)
	}
	return r, nil
}
