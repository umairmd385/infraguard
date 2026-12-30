package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/protection"
	htmlreport "github.com/umairmd385/infraguard/internal/report"
	"github.com/umairmd385/infraguard/internal/safefile"
	"github.com/umairmd385/infraguard/internal/store"
)

var runFolder = regexp.MustCompile(`^[0-9a-f]{32}$`)

func parseReportFlags(args []string) (input, format string, ok bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--input" && i+1 < len(args) && input == "":
			i++
			input = args[i]
		case strings.HasPrefix(arg, "--input=") && input == "":
			input = strings.TrimPrefix(arg, "--input=")
		case arg == "--format" && i+1 < len(args) && format == "":
			i++
			format = args[i]
		case strings.HasPrefix(arg, "--format=") && format == "":
			format = strings.TrimPrefix(arg, "--format=")
		default:
			return "", "", false
		}
	}
	return input, format, input != "" && (format == "html" || format == "sarif")
}

// unverifiedInput is said of a report that no audit ledger can be held against.
const unverifiedInput = "UNVERIFIED INPUT: not in a run folder, so it was not checked against an audit ledger and may have been edited"

// readReportFile decodes a report. One that sits in a run folder, a directory
// named by a run ID, must be the publication its ledger records, or it is
// refused. Any other is read and reported as unverified.
func readReportFile(label, path string, diag *output.Sink, keys ...[]byte) (_ findings.Report, verified bool, code int) {
	refuse := func(format string, args ...any) (findings.Report, bool, int) {
		diag.Line(label+": "+format, args...)
		return findings.Report{}, false, ExitInvalid
	}
	raw, err := safefile.Read(path, findings.MaxReport+protection.StoredOverhead)
	if err != nil {
		diag.Line("%s: %s", label, err)
		if errors.Is(err, safefile.ErrUnsupported) {
			return findings.Report{}, false, ExitUnmet
		}
		return findings.Report{}, false, ExitInvalid
	}
	abs, err := safefile.Absolute(path)
	if err != nil {
		return refuse("%s", err)
	}
	if dir := filepath.Dir(abs); runFolder.MatchString(filepath.Base(dir)) {
		var key []byte
		if len(keys) > 0 {
			key = keys[0]
		}
		res, err := store.InspectWithKey(filepath.Dir(dir), filepath.Base(dir), key)
		if err != nil {
			return refuse("report does not verify against its run folder: %s", err)
		}
		if !res.Published {
			return refuse("report does not verify against its run folder: %s", res.Reason)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != res.Digest {
			return refuse("report does not verify against its run folder: this file is not the published report")
		}
		if filepath.Base(abs) == "report.json.enc" && res.Report != nil {
			return *res.Report, true, ExitOK
		}
		verified = true
	}
	rep, err := findings.Decode(raw)
	if err != nil {
		return refuse("invalid report file: %s", err)
	}
	if !verified {
		diag.Line("%s: warning: unverified input: not in a run folder, so it was not checked against an audit ledger and may have been edited", label)
	}
	return rep, verified, ExitOK
}

func runReport(inputPath, format string, stdout io.Writer, diag *output.Sink, keys ...[]byte) int {
	rep, verified, code := readReportFile("report", inputPath, diag, keys...)
	if code != ExitOK {
		return code
	}
	var notices []string
	if !verified {
		notices = []string{unverifiedInput}
	}
	var buf bytes.Buffer
	render := htmlreport.RenderHTML
	if format == "sarif" {
		render = htmlreport.RenderSARIF
	}
	if err := render(&buf, rep, notices...); err != nil {
		diag.Line("report: render failed: %s", err)
		return ExitInternal
	}
	n, werr := stdout.Write(buf.Bytes())
	if werr != nil || n != buf.Len() {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	if htmlreport.SARIFIncomplete(rep) {
		if format == "sarif" {
			diag.Line("report: warning: the scan was incomplete, so a consumer such as GitHub code scanning may treat missing results as fixed; do not upload this as a clean run")
		} else {
			diag.Line("report: warning: the scan was incomplete; a finding missing from this page is not a problem that is gone")
		}
		return engine.ExitIncomplete
	}
	return ExitOK
}

func maybeWriteAuditHTML(formats []string, root, runID string, rep *findings.Report, out *output.Sink, say func(string, ...any), code int) int {
	if !slices.Contains(formats, "html") || rep == nil {
		return code
	}
	var buf bytes.Buffer
	if err := htmlreport.RenderHTML(&buf, *rep); err != nil {
		say("html report render failed: %s", err)
		if code == ExitOK {
			return ExitInternal
		}
		return code
	}
	if err := safefile.WritePrivateFile(filepath.Join(root, runID), "report.html", buf.Bytes()); err != nil {
		say("html report write failed: %s", err)
		if code == ExitOK {
			return ExitInternal
		}
		return code
	}
	out.Line("report_html %s", filepath.Join(root, runID, "report.html"))
	return code
}
