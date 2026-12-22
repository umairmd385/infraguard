package cli

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/findings"
	"github.com/umairmd385/infraguard/internal/output"
	htmlreport "github.com/umairmd385/infraguard/internal/report"
	"github.com/umairmd385/infraguard/internal/safefile"
)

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

func readReportFile(label, path string, diag *output.Sink) (findings.Report, int) {
	raw, err := safefile.Read(path, findings.MaxReport)
	if err != nil {
		diag.Line("%s: %s", label, err)
		if errors.Is(err, safefile.ErrUnsupported) {
			return findings.Report{}, ExitUnmet
		}
		return findings.Report{}, ExitInvalid
	}
	rep, err := findings.Decode(raw)
	if err != nil {
		diag.Line("%s: invalid report file: %s", label, err)
		return findings.Report{}, ExitInvalid
	}
	return rep, ExitOK
}

func runReport(inputPath, format string, stdout io.Writer, diag *output.Sink) int {
	rep, code := readReportFile("report", inputPath, diag)
	if code != ExitOK {
		return code
	}
	var buf bytes.Buffer
	render := htmlreport.RenderHTML
	if format == "sarif" {
		render = htmlreport.RenderSARIF
	}
	if err := render(&buf, rep); err != nil {
		diag.Line("report: render failed: %s", err)
		return ExitInternal
	}
	n, werr := stdout.Write(buf.Bytes())
	if werr != nil || n != buf.Len() {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	if format == "sarif" && htmlreport.SARIFIncomplete(rep) {
		diag.Line("report: warning: the scan was incomplete, so a consumer such as GitHub code scanning may treat missing results as fixed; do not upload this as a clean run")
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
