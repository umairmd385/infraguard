package cli

import (
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
)

type offlineFlags struct{ path, format, advisories, digest string }

func parseOffline(args []string) (offlineFlags, bool) {
	f := offlineFlags{}
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		var dest *string
		switch name {
		case "--path":
			dest = &f.path
		case "--format":
			dest = &f.format
		case "--advisories":
			dest = &f.advisories
		case "--advisories-sha256":
			dest = &f.digest
		default:
			return f, false
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if *dest != "" || value == "" || strings.HasPrefix(value, "--") {
			return f, false
		}
		*dest = value
	}
	if f.format == "" {
		f.format = "json"
	}
	return f, f.path != "" && (f.format == "json" || f.format == "sarif") && (f.advisories == "") == (f.digest == "")
}

func runOffline(f offlineFlags, stdout io.Writer, diag *output.Sink) int {
	var db *offline.Database
	var err error
	if f.advisories != "" {
		db, err = offline.LoadDatabase(f.advisories, f.digest, time.Now().UTC())
		if err != nil {
			diag.Line("assess: %s", err)
			return ExitInvalid
		}
	}
	r, err := offline.Assess(f.path, db)
	if err != nil {
		diag.Line("assess: %s", err)
		return ExitInvalid
	}
	if f.format == "sarif" {
		err = offline.SARIF(stdout, r)
	} else {
		err = json.NewEncoder(stdout).Encode(r)
	}
	if err != nil {
		diag.Line("assess: cannot write output")
		return ExitInternal
	}
	if r.Incomplete {
		return engine.ExitIncomplete
	}
	if len(r.Findings) != 0 {
		return engine.ExitFindings
	}
	return ExitOK
}
