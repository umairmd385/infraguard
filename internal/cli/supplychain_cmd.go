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

func parseAnchorFlags(args []string) (dir, runID, verifyPath string, ok bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--dir" && i+1 < len(args) && dir == "":
			i++
			dir = args[i]
		case strings.HasPrefix(arg, "--dir=") && dir == "":
			dir = strings.TrimPrefix(arg, "--dir=")
		case arg == "--run" && i+1 < len(args) && runID == "":
			i++
			runID = args[i]
		case strings.HasPrefix(arg, "--run=") && runID == "":
			runID = strings.TrimPrefix(arg, "--run=")
		case arg == "--verify" && i+1 < len(args) && verifyPath == "":
			i++
			verifyPath = args[i]
		case strings.HasPrefix(arg, "--verify=") && verifyPath == "":
			verifyPath = strings.TrimPrefix(arg, "--verify=")
		default:
			return "", "", "", false
		}
	}
	return dir, runID, verifyPath, dir != "" && runID != ""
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

func runAnchor(dir, runID, verifyPath string, stdout io.Writer, diag *output.Sink) int {
	if verifyPath == "" {
		receipt, err := supplychain.CreateAnchor(dir, runID, time.Now().UTC())
		if err != nil {
			diag.Line("anchor: %s", err)
			return ExitInternal
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(receipt); err != nil {
			diag.Line("internal error: output could not be written")
			return ExitInternal
		}
		return ExitOK
	}

	raw, err := safefile.Read(verifyPath, 64<<10)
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
	if err := supplychain.VerifyAnchorAgainstRun(dir, runID, receipt); err != nil {
		diag.Line("anchor verify: %s", err)
		return ExitInternal
	}
	out := output.New(stdout)
	out.Line("anchor verified: run %s root_digest %s records %d", runID, receipt.RootDigest, receipt.AuditRecords)
	if out.Err() != nil {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	return ExitOK
}
