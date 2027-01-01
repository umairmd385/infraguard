package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/assessment"
	"github.com/umairmd385/infraguard/internal/engine"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
)

type offlineFlags struct {
	path, manifest, format, advisories, digest, baseline, workers string
	livePlan, sealVault, out                                      string
	allowLive                                                     bool
}

func parseOffline(args []string) (offlineFlags, bool) {
	f := offlineFlags{}
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		var dest *string
		switch name {
		case "--allow-live":
			if inline || f.allowLive {
				return f, false
			}
			f.allowLive = true
			continue
		case "--live-plan":
			dest = &f.livePlan
		case "--seal-vault":
			dest = &f.sealVault
		case "--out":
			dest = &f.out
		case "--path":
			dest = &f.path
		case "--manifest":
			dest = &f.manifest
		case "--baseline":
			dest = &f.baseline
		case "--workers":
			dest = &f.workers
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
	if f.livePlan != "" {
		return f, f.allowLive && f.sealVault != "" && f.out != "" && f.path == "" && f.manifest == "" &&
			f.baseline == "" && f.workers == "" && f.advisories == "" && f.digest == "" && f.format == "json"
	}
	if f.allowLive || (f.sealVault != "" || f.out != "") && (f.sealVault == "" || f.out == "" || f.manifest == "" || f.format != "json") {
		return f, false
	}
	if f.manifest != "" {
		if f.workers != "" {
			n, err := strconv.Atoi(f.workers)
			if err != nil || n < 1 || n > 4 {
				return f, false
			}
		}
		switch f.format {
		case "json", "html", "sarif", "markdown", "csv", "junit", "jsonl":
			return f, f.path == "" && f.advisories == "" && f.digest == ""
		default:
			return f, false
		}
	}
	return f, f.baseline == "" && f.workers == "" && f.path != "" && (f.format == "json" || f.format == "sarif") && (f.advisories == "") == (f.digest == "")
}

func runOffline(f offlineFlags, stdout io.Writer, diag *output.Sink) int {
	if f.livePlan != "" {
		return ExitInvalid
	} // live execution requires the host environment
	if f.manifest != "" {
		workers := 2
		if f.workers != "" {
			workers, _ = strconv.Atoi(f.workers)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		r, err := assessment.LoadContext(ctx, f.manifest, time.Now().UTC(), workers)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				diag.Line("assess: cancelled")
				return engine.ExitIncomplete
			}
			diag.Line("assess: %s", err)
			return ExitInvalid
		}
		if f.baseline != "" {
			r.Comparison, err = assessment.CompareFile(f.baseline, r)
			if err != nil {
				diag.Line("assess: invalid or incompatible baseline")
				return ExitInvalid
			}
		}
		var renderErr error
		if f.sealVault != "" {
			renderErr = writeSealedAssessment(f.sealVault, f.out, func(w io.Writer) error { return assessment.Render(w, "json", r) })
		} else {
			renderErr = assessment.Render(stdout, f.format, r)
		}
		if renderErr != nil {
			diag.Line("assess: cannot write output")
			return ExitInternal
		}
		if r.Policy != nil && len(r.Policy.Violations) > 0 {
			return engine.ExitFindings
		}
		if r.Status != "complete" || r.Policy != nil && !r.Policy.CoverageMet {
			return engine.ExitIncomplete
		}
		if r.Policy == nil && r.HasFindings() {
			return engine.ExitFindings
		}
		return ExitOK
	}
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
