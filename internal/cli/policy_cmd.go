package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/umairmd385/infraguard/internal/assessment"
	"github.com/umairmd385/infraguard/internal/cloudposture"
	"github.com/umairmd385/infraguard/internal/infra"
	"github.com/umairmd385/infraguard/internal/intelligence"
	"github.com/umairmd385/infraguard/internal/offline"
	"github.com/umairmd385/infraguard/internal/output"
)

func runPolicy(path string, w io.Writer, diag *output.Sink) int {
	p, err := assessment.ValidatePolicy(path, time.Now().UTC())
	if err != nil {
		diag.Line("policy: invalid or unsafe policy")
		return ExitInvalid
	}
	if json.NewEncoder(w).Encode(p) != nil {
		return ExitInternal
	}
	return ExitOK
}

type controlRow struct {
	Rule    string               `json:"rule"`
	Mapping intelligence.Mapping `json:"mapping"`
}

func runCompliance(format string, w io.Writer, diag *output.Sink) int {
	var rows []controlRow
	add := func(id string) {
		for _, m := range intelligence.Controls(id) {
			rows = append(rows, controlRow{id, m})
		}
	}
	for _, r := range infra.Rules() {
		add(r.ID)
	}
	for _, r := range offline.Rules() {
		add(r.ID)
	}
	for _, r := range cloudposture.Rules() {
		add(r.ID)
	}
	var err error
	if format == "json" {
		err = json.NewEncoder(w).Encode(struct {
			Version  int          `json:"version"`
			Coverage string       `json:"coverage"`
			Mappings []controlRow `json:"mappings"`
		}{1, "partial", rows})
	} else {
		_, err = fmt.Fprintln(w, "Technical mappings only. Unlisted controls are unassessed.")
		for _, r := range rows {
			if err != nil {
				break
			}
			_, err = fmt.Fprintf(w, "%s  %s %s  %s\n", r.Rule, r.Mapping.Framework, r.Mapping.Control, r.Mapping.Rationale)
		}
	}
	if err != nil {
		diag.Line("compliance: cannot write output")
		return ExitInternal
	}
	return ExitOK
}
