package cli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/supplychain"
)

type anchorFlags struct {
	dir, runID, verify, signKey, trustedKey string
}

func parseAnchorFlags(args []string) (anchorFlags, bool) {
	var f anchorFlags
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		var field *string
		switch name {
		case "--dir":
			field = &f.dir
		case "--run":
			field = &f.runID
		case "--verify":
			field = &f.verify
		case "--sign-key":
			field = &f.signKey
		case "--trusted-key":
			field = &f.trustedKey
		default:
			return anchorFlags{}, false
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if value == "" || *field != "" || strings.HasPrefix(value, "--") {
			return anchorFlags{}, false
		}
		*field = value
	}
	return f, f.dir != "" && f.runID != "" && (f.signKey == "" || f.verify == "") && (f.trustedKey == "" || f.verify != "")
}

func runSBOM(stdout io.Writer, diag *output.Sink) int {
	var fallback []byte
	if b, err := os.ReadFile("go.mod"); err == nil {
		fallback = b
	}
	bom, err := supplychain.BuildInfoSBOM(Version, fallback, time.Now().UTC())
	if err != nil {
		diag.Line("sbom: %s", err)
		if errors.Is(err, supplychain.ErrLicenseViolation) {
			return ExitUnmet
		}
		return ExitInternal
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bom); err != nil {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	return ExitOK
}

func runAnchor(f anchorFlags, stdout io.Writer, diag *output.Sink, keys ...[]byte) int {
	if f.verify == "" {
		receipt, err := supplychain.CreateAnchor(f.dir, f.runID, time.Now().UTC(), keys...)
		if err != nil {
			diag.Line("anchor: %s", err)
			return ExitInternal
		}
		if f.signKey != "" {
			key, err := safefile.ReadSecret(f.signKey, 256)
			if err != nil {
				diag.Line("anchor signing key: %s", err)
				return ExitInvalid
			}
			receipt, err = supplychain.SignAnchor(receipt, strings.TrimSpace(string(key)))
			clear(key)
			if err != nil {
				diag.Line("anchor: %s", err)
				return ExitInvalid
			}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(receipt); err != nil {
			diag.Line("internal error: output could not be written")
			return ExitInternal
		}
		return ExitOK
	}

	raw, err := safefile.Read(f.verify, 64<<10)
	if err != nil {
		diag.Line("anchor verify: %s", err)
		if errors.Is(err, safefile.ErrUnsupported) {
			return ExitUnmet
		}
		return ExitInvalid
	}
	receipt, err := supplychain.ParseAnchor(raw)
	if err != nil {
		diag.Line("anchor verify: %s", err)
		return ExitInvalid
	}
	if f.trustedKey != "" {
		key, err := safefile.Read(f.trustedKey, 256)
		if err != nil {
			diag.Line("anchor trusted key: %s", err)
			return ExitInvalid
		}
		if err := supplychain.CheckAnchorSigner(receipt, strings.TrimSpace(string(key))); err != nil {
			diag.Line("anchor verify: %s", err)
			return ExitInvalid
		}
	} else {
		diag.Line("anchor verify: warning: signer identity is not pinned; use a signed receipt and --trusted-key")
	}
	if err := supplychain.VerifyAnchorAgainstRun(f.dir, f.runID, receipt, keys...); err != nil {
		diag.Line("anchor verify: %s", err)
		return ExitInternal
	}
	out := output.New(stdout)
	out.Line("anchor verified: run %s root_digest %s records %d", f.runID, receipt.RootDigest, receipt.AuditRecords)
	if out.Err() != nil {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	return ExitOK
}
