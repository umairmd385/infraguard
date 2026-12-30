package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/history"
	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/safefile"
)

func parseDiffFlags(args []string) (prev, curr, format string, ok bool) {
	format = "text"
	seenFmt := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--previous" && i+1 < len(args) && prev == "":
			i++
			prev = args[i]
		case strings.HasPrefix(arg, "--previous=") && prev == "":
			prev = strings.TrimPrefix(arg, "--previous=")
		case arg == "--current" && i+1 < len(args) && curr == "":
			i++
			curr = args[i]
		case strings.HasPrefix(arg, "--current=") && curr == "":
			curr = strings.TrimPrefix(arg, "--current=")
		case arg == "--format" && i+1 < len(args) && !seenFmt:
			i++
			format, seenFmt = args[i], true
		case strings.HasPrefix(arg, "--format=") && !seenFmt:
			format, seenFmt = strings.TrimPrefix(arg, "--format="), true
		default:
			return "", "", "", false
		}
	}
	validFmt := format == "text" || format == "json" || format == "html"
	return prev, curr, format, prev != "" && curr != "" && validFmt
}

func parseHistoryFlags(args []string) (dir, format string, ok bool) {
	format = "text"
	seenFmt := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--dir" && i+1 < len(args) && dir == "":
			i++
			dir = args[i]
		case strings.HasPrefix(arg, "--dir=") && dir == "":
			dir = strings.TrimPrefix(arg, "--dir=")
		case arg == "--format" && i+1 < len(args) && !seenFmt:
			i++
			format, seenFmt = args[i], true
		case strings.HasPrefix(arg, "--format=") && !seenFmt:
			format, seenFmt = strings.TrimPrefix(arg, "--format="), true
		default:
			return "", "", false
		}
	}
	validFmt := format == "text" || format == "json"
	return dir, format, dir != "" && validFmt
}

func runDiff(prevPath, currPath, format string, stdout io.Writer, diag *output.Sink, keys ...[]byte) int {
	prev, prevVerified, code := readReportFile("diff (previous)", prevPath, diag, keys...)
	if code != ExitOK {
		return code
	}
	curr, currVerified, code := readReportFile("diff (current)", currPath, diag, keys...)
	if code != ExitOK {
		return code
	}

	comp, err := history.Compare(prev, curr)
	if err != nil {
		diag.Line("diff: %s", err)
		return ExitInvalid
	}

	if !prevVerified {
		comp.Unverified = append(comp.Unverified, "previous")
	}
	if !currVerified {
		comp.Unverified = append(comp.Unverified, "current")
	}

	var buf bytes.Buffer
	switch format {
	case "json":
		err = history.RenderJSON(&buf, comp)
	case "html":
		err = history.RenderHTML(&buf, comp)
	default:
		err = history.RenderText(&buf, comp)
	}
	if err != nil {
		diag.Line("diff: render failed: %s", err)
		return ExitInternal
	}
	n, werr := stdout.Write(buf.Bytes())
	if werr != nil || n != buf.Len() {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	if comp.Summary.Regression {
		return engine.ExitFindings
	}
	if comp.Current.Execution != "complete" || comp.Summary.Indeterminate > 0 {
		return engine.ExitIncomplete
	}
	return ExitOK
}

func runHistory(dir, format string, stdout io.Writer, diag *output.Sink, keys ...[]byte) int {
	records, err := history.List(dir, keys...)
	if err != nil {
		diag.Line("history: %s", err)
		if errors.Is(err, safefile.ErrUnsupported) {
			return ExitUnmet
		}
		return ExitInvalid
	}
	var buf bytes.Buffer
	switch format {
	case "json":
		err = history.RenderHistoryJSON(&buf, records)
	default:
		err = history.RenderHistoryText(&buf, records)
	}
	if err != nil {
		diag.Line("history: render failed: %s", err)
		return ExitInternal
	}
	n, werr := stdout.Write(buf.Bytes())
	if werr != nil || n != buf.Len() {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	for _, r := range records {
		if !r.Published {
			diag.Line("history: warning: at least one run is UNVERIFIED: do not rely on it")
			return engine.ExitIncomplete
		}
	}
	return ExitOK
}
