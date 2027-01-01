package cli

import (
	"path"
	"strings"

	auditledger "github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/protection"
	"github.com/umairmd385/infraguard/internal/safefile"
)

type protectFlags struct {
	mode, kind, in, out, key, vault string
	fields                          []string
}

func parseProtect(args []string) (protectFlags, bool) {
	var f protectFlags
	if len(args) == 0 || args[0] != "seal" && args[0] != "open" && args[0] != "redact" {
		return f, false
	}
	f.mode = args[0]
	for i := 1; i < len(args); i++ {
		name, v, inline := strings.Cut(args[i], "=")
		if name == "--field" && f.mode == "redact" {
			if !inline && i+1 < len(args) {
				i++
				v = args[i]
			}
			if v == "" || len(f.fields) >= 128 {
				return f, false
			}
			f.fields = append(f.fields, v)
			continue
		}
		var field *string
		switch name {
		case "--kind":
			field = &f.kind
		case "--in":
			field = &f.in
		case "--out":
			field = &f.out
		case "--key":
			field = &f.key
		case "--vault":
			field = &f.vault
		default:
			return f, false
		}
		if !inline && i+1 < len(args) {
			i++
			v = args[i]
		}
		if v == "" || strings.HasPrefix(v, "--") || *field != "" {
			return f, false
		}
		*field = v
	}
	keyOK := f.key != "" && f.vault == "" && f.mode != "redact" ||
		f.vault != "" && f.key == "" && f.mode == "open" && (f.kind == "stored" || f.kind == "ledger") ||
		f.key == "" && f.vault == "" && f.mode == "redact"
	return f, (f.kind == "snapshot" || f.kind == "evidence" || (f.kind == "stored" || f.kind == "ledger") && f.mode == "open") && f.in != "" && f.out != "" && keyOK
}

func runProtect(f protectFlags, diag *output.Sink) int {
	if f.mode == "redact" {
		raw, err := safefile.Read(f.in, protection.MaxPlaintext)
		if err != nil {
			diag.Line("protect: cannot read input file")
			return ExitInvalid
		}
		defer clear(raw)
		result, err := protection.Redact(f.kind, raw, f.fields)
		if err != nil {
			diag.Line("protect: invalid document or redaction fields")
			return ExitInvalid
		}
		defer clear(result)
		outPath, err := safefile.Absolute(f.out)
		if err != nil || safefile.WritePrivateFile(path.Dir(outPath), path.Base(outPath), result) != nil {
			diag.Line("protect: cannot create private output file")
			return ExitInternal
		}
		return ExitOK
	}
	outPath, err := safefile.Absolute(f.out)
	if err != nil {
		diag.Line("protect: invalid output path")
		return ExitInvalid
	}
	var keys [][]byte
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	if f.vault != "" {
		_, ok := separateVaultOutput(f.vault, outPath)
		if !ok {
			diag.Line("protect: output must be outside the vault")
			return ExitInvalid
		}
		keys, err = protection.VaultKeys(f.vault)
		if err != nil {
			diag.Line("protect: cannot open private vault")
			return ExitInvalid
		}
	} else {
		keyPath, e := safefile.Absolute(f.key)
		if e != nil || path.Dir(outPath) == path.Dir(keyPath) {
			diag.Line("protect: output must be in a different directory from the key")
			return ExitInvalid
		}
		rawKey, e := safefile.ReadSecret(keyPath, 256)
		if e != nil {
			diag.Line("protect: cannot read private key file")
			return ExitInvalid
		}
		key, e := protection.ParseKey(rawKey)
		clear(rawKey)
		if e != nil {
			diag.Line("protect: invalid key")
			return ExitInvalid
		}
		keys = append(keys, key)
	}
	limit := int64(protection.MaxPlaintext)
	if f.kind == "stored" {
		limit += protection.StoredOverhead
	} else if f.kind == "ledger" {
		limit = auditledger.MaxSize
	} else if f.mode == "open" {
		limit = protection.MaxEnvelope
	}
	raw, err := safefile.Read(f.in, limit)
	if err != nil {
		diag.Line("protect: cannot read input")
		return ExitInvalid
	}
	defer clear(raw)
	var result []byte
	switch {
	case f.kind == "ledger":
		in, aerr := safefile.Absolute(f.in)
		if aerr != nil || path.Base(in) != "audit.jsonl" || !runFolder.MatchString(path.Base(path.Dir(in))) || path.Dir(in) == path.Dir(outPath) {
			err = protection.ErrProtected
			break
		}
		result, err = auditledger.ExportConfidentialWithKeys(raw, path.Base(path.Dir(in)), keys...)
	case f.kind == "stored":
		// A file a run encrypted is bound to the run and its name: both are
		// taken from where it lies.
		in, aerr := safefile.Absolute(f.in)
		name, sealed := strings.CutSuffix(path.Base(in), ".enc")
		if aerr != nil || !sealed {
			err = protection.ErrProtected
			break
		}
		key, keyErr := protection.SelectStoredKey(raw, keys...)
		if keyErr != nil {
			err = keyErr
			break
		}
		result, err = protection.OpenStored(key, path.Base(path.Dir(in)), name, raw)
	case f.mode == "seal":
		result, err = protection.Seal(f.kind, keys[0], raw)
	default:
		result, err = protection.Open(f.kind, keys[0], raw)
	}
	if err != nil {
		diag.Line("protect: authentication or encryption failed")
		return ExitInvalid
	}
	defer clear(result)
	if err = safefile.WritePrivateFile(path.Dir(outPath), path.Base(outPath), result); err != nil {
		diag.Line("protect: cannot create private output file")
		return ExitInternal
	}
	return ExitOK
}
