package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/umairmd385/infraguard/internal/protection"
)

// ExportConfidential verifies a ledger and returns a non-authoritative
// plaintext presentation. It never changes the source ledger.
func ExportConfidential(raw, key []byte, runID string) ([]byte, error) {
	return confidentialEvents(raw, key, runID, true)
}

// VerifyConfidential checks the chain and authenticates each encrypted event.
func VerifyConfidential(raw, key []byte, runID string) error {
	_, err := confidentialEvents(raw, key, runID, false)
	return err
}

func confidentialEvents(raw, key []byte, runID string, export bool) ([]byte, error) {
	s, err := Verify(bytes.NewReader(raw))
	if err != nil || s.RunID != runID || len(key) != 32 {
		return nil, ErrTampered
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("infraguard confidential audit v1"))
	derived := mac.Sum(nil)
	defer clear(derived)
	sum := sha256.Sum256(raw)
	var out bytes.Buffer
	if export {
		fmt.Fprintf(&out, `{"format":"infraguard-audit-export-v1","source_sha256":"%s","events":[`, hex.EncodeToString(sum[:]))
	}
	count := 0
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 4096), MaxLine+1)
	for sc.Scan() {
		var r record
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			return nil, ErrTampered
		}
		data := r.Data
		if r.Type != "run-start" {
			sealed, err := base64.StdEncoding.DecodeString(data["sealed"])
			if err != nil {
				return nil, ErrTampered
			}
			plain, err := protection.OpenStored(derived, runID, "audit-event-"+itoa(r.Seq), sealed)
			if err != nil {
				return nil, ErrTampered
			}
			var decoded map[string]string
			err = json.Unmarshal(plain, &decoded)
			clear(plain)
			if err != nil {
				return nil, ErrTampered
			}
			for k, v := range data {
				if k != "sealed" && decoded[k] != v {
					return nil, ErrTampered
				}
			}
			data = decoded
		}
		if !export {
			count++
			continue
		}
		event, err := json.Marshal(struct {
			Seq  int               `json:"seq"`
			Time string            `json:"time"`
			Type string            `json:"type"`
			Data map[string]string `json:"data"`
		}{r.Seq, r.Time, r.Type, data})
		if err != nil || out.Len()+len(event)+2 > MaxSize {
			clear(out.Bytes())
			return nil, ErrRecord
		}
		if count > 0 {
			out.WriteByte(',')
		}
		out.Write(event)
		clear(event)
		count++
	}
	if sc.Err() != nil || count != s.Records {
		clear(out.Bytes())
		return nil, ErrTampered
	}
	if export {
		out.WriteString("]}")
	}
	return out.Bytes(), nil
}

// ExportConfidentialWithKeys selects a retained key using the first sealed
// event's key identifier. ExportConfidential authenticates the complete ledger
// before any plaintext is returned.
func ExportConfidentialWithKeys(raw []byte, runID string, keys ...[]byte) ([]byte, error) {
	if len(raw) > MaxSize {
		return nil, ErrTampered
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 4096), MaxLine+1)
	for sc.Scan() {
		var r record
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			return nil, ErrTampered
		}
		if r.Type == "run-start" {
			continue
		}
		sealed, err := base64.StdEncoding.DecodeString(r.Data["sealed"])
		if err != nil {
			return nil, ErrTampered
		}
		for _, key := range keys {
			if len(key) != 32 {
				continue
			}
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write([]byte("infraguard confidential audit v1"))
			derived := mac.Sum(nil)
			_, err := protection.SelectStoredKey(sealed, derived)
			clear(derived)
			if err == nil {
				return ExportConfidential(raw, key, runID)
			}
		}
		return nil, ErrTampered
	}
	return nil, ErrTampered
}
