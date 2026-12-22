package authz

import (
	"errors"
	"strconv"

	"github.com/umairmd385/infraguard/internal/config"
	"github.com/umairmd385/infraguard/internal/findings"
)

// loadExceptions reads and verifies the finding exceptions once, at run start,
// for every activity. The files are not watched: a later change applies from
// the next run.
func (s *snapshot) loadExceptions(c *config.Config) error {
	if c.Policy.ExceptionsFile == "" {
		return nil
	}
	_, data, err := readBeside(c, "exceptions file", c.Policy.ExceptionsFile, maxGrants)
	if err != nil {
		return err
	}
	s.digests["exceptions"] = digest(data)
	afterRead("exceptions")
	entries, err := config.ParseExceptions(data)
	if err != nil {
		var e *config.Error
		if errors.As(err, &e) {
			return &config.Error{Kind: e.Kind, Field: "exceptions file: " + e.Field, Line: e.Line, Msg: e.Msg}
		}
		return err
	}
	list := make([]findings.Exception, len(entries))
	for i, e := range entries {
		list[i] = findings.Exception{
			ID: e.ID, Activity: e.Activity, Fingerprint: e.Fingerprint, CheckID: e.CheckID,
			AssetKind: e.AssetKind, Asset: e.Asset, StableKey: e.StableKey, MaxSeverity: e.MaxSeverity,
			ApprovedBy: e.ApprovedBy, Reference: e.Reference, DocumentSHA256: e.DocumentSHA256,
			NotBefore: e.NotBefore, NotAfter: e.NotAfter, Revoked: e.Revoked,
		}
	}
	// Validated first: this also bounds how many documents are read below.
	set, err := findings.NewExceptionSet(list, s.activity, s.wall0)
	if err != nil {
		return &config.Error{Kind: config.Invalid, Field: "exceptions file", Msg: err.Error()}
	}
	read := map[string]string{} // one approval may back many entries
	for i, e := range entries {
		sum, ok := read[e.Document]
		field := "exceptions file: exceptions[" + strconv.Itoa(i) + "].document"
		if !ok {
			_, doc, err := readBeside(c, field, e.Document, maxDocument)
			if err != nil {
				return err
			}
			sum = digest(doc)
			read[e.Document] = sum
		}
		if sum != e.DocumentSHA256 {
			return refuse(field, "digest does not match the exception")
		}
	}
	s.exceptions = set
	return nil
}
