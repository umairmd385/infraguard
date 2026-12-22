package config

import (
	"strconv"
	"strings"
	"time"
)

// Exception is one schema-valid record of an exceptions file. Being listed
// accepts nothing: see package authz and findings.NewExceptionSet, which checks
// what the record says.
type Exception struct {
	ID, Fingerprint, Activity            string
	CheckID, AssetKind, Asset, StableKey string
	MaxSeverity                          string
	NotBefore, NotAfter                  time.Time
	Reason, ApprovedBy, Reference        string
	Document, DocumentSHA256             string
	Revoked                              bool
}

// ParseExceptions reads an exceptions file as strictly as a grants file. Any
// invalid record rejects the file.
func ParseExceptions(data []byte) ([]Exception, error) {
	tree, err := parseTree(data)
	if err != nil {
		return nil, err
	}
	d := &decoder{}
	root := d.asObject("", tree, "version", "exceptions")
	root.require("version", "exceptions")
	root.integer("version", 0, 1, 1)

	var out []Exception
	if n := root.m["exceptions"]; n != nil {
		if n.Kind != sequenceNode {
			d.fail("exceptions", n, "must be a list")
		} else {
			for i, item := range n.Content {
				out = append(out, d.exception("exceptions["+strconv.Itoa(i)+"]", item))
			}
		}
	}
	if d.err != nil {
		return nil, d.err
	}
	return out, nil
}

func (d *decoder) exception(path string, n *node) Exception {
	keys := []string{"id", "fingerprint", "activity", "check_id", "asset_kind", "asset", "stable_key",
		"max_severity", "not_before", "not_after", "reason", "approved_by", "reference", "document",
		"document_sha256", "revoked"}
	o := d.asObject(path, n, keys...)
	o.require(keys[:len(keys)-1]...) // all but revoked
	bad := func(key, msg string) { d.fail(o.field(key), o.m[key], msg) }

	e := Exception{
		ID:             o.str("id", ""),
		Fingerprint:    o.str("fingerprint", ""),
		Activity:       o.str("activity", ""),
		CheckID:        o.str("check_id", ""),
		AssetKind:      o.str("asset_kind", ""),
		Asset:          o.str("asset", ""),
		StableKey:      o.str("stable_key", ""),
		MaxSeverity:    o.str("max_severity", ""),
		NotBefore:      o.timestamp("not_before"),
		NotAfter:       o.timestamp("not_after"),
		Reason:         o.str("reason", ""),
		ApprovedBy:     o.str("approved_by", ""),
		Reference:      o.str("reference", ""),
		Document:       o.str("document", ""),
		DocumentSHA256: o.str("document_sha256", ""),
		Revoked:        o.boolean("revoked", false),
	}
	for _, key := range []string{"approved_by", "reference"} {
		if v := o.str(key, ""); strings.TrimSpace(v) == "" || len(v) > 256 {
			bad(key, "must be 1 to 256 characters")
		}
	}
	if strings.TrimSpace(e.Reason) == "" {
		bad("reason", "must not be empty")
	}
	if !isLocalFilePath(e.Document) {
		bad("document", "must be a relative path inside the configuration directory")
	}
	if !sha256Hex.MatchString(e.DocumentSHA256) {
		bad("document_sha256", "must be 64 lowercase hexadecimal characters")
	}
	return e
}
