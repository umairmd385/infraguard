package active

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
)

// The Nuclei templates, copied unmodified from projectdiscovery/nuclei-templates
// v10.5.4 (MIT, see templates/LICENSE.md). Editing one breaks its signature, and
// adding one is a code review: templates_test.go holds the rules.
//
//go:embed templates
var templateFiles embed.FS

// pinnedTemplate is what was reviewed: the file, and the only things about it a
// result may say. Nothing a scanner prints becomes a title or a severity.
type pinnedTemplate struct {
	sha256    string
	requests  int // per scanned URL, unless it stops at a first match
	name      string
	severity  string
	needsName bool // some paths are built from a domain name the URL does not have
	stops     bool // a match ends the template's requests
}

var pinnedTemplates = map[string]pinnedTemplate{
	"apache-server-status": {sha256: "a0b401b09818e26203a06fdfdffdfd3a5a1af18a7b3ebd72eaaa982adb27f456",
		requests: 2, name: "Apache Server Status Disclosure", severity: "low"},
	"debug-vars": {sha256: "2e072469a3979f24d3cd89b848786af91bd0d6087c3091e97206968fba74b2b3",
		requests: 1, name: "Golang Expvar - Detect", severity: "low"},
	"ds-store-file": {sha256: "eeaa88a701796f263e8e4c32a5d16ae3e18b2cc97d65338632e4ac8b9e49b7a8",
		requests: 1, name: "DS_Store File - Exposed", severity: "low"},
	"exposed-svn": {sha256: "4f99844c8a34d0d418b1b56a708199f157c66b94f91dc551ed0fb73556c80192",
		requests: 1, name: "SVN Configuration - Detect", severity: "medium"},
	"git-config": {sha256: "bd8bdfa0b5ed5bf4d3712edb793adfd0987d9282e51c6f7d673bf14b9e4dd524",
		requests: 1, name: "Git Configuration - Detect", severity: "medium"},
	"htpasswd-detection": {sha256: "c3237fd7d8caf732c23396451209d45cc9138e05632feb54afc1d056fcdd8c01",
		requests: 1, name: "Apache htpasswd Config - Detect", severity: "high"},
	"laravel-env": {sha256: "37566f5fb1764be65072836390d4ff3f40af4917ecf00bdb08dbfcf862bb09c7",
		requests: 22, name: "Laravel - Sensitive Information Disclosure", severity: "high", needsName: true},
	"openapi": {sha256: "1a5541ec8f60d5a5fe56cc15a20b95e7609ebec177ec0ac910b99df8d114981b",
		requests: 1, name: "OpenAPI - Detect", severity: "info"},
	"phpinfo-files": {sha256: "8cbe8c980a71099bcaf84f195bf46fef9b24b3b7caa8476f713a4c01ed044a31",
		requests: 28, name: "PHPinfo Page - Detect", severity: "low", stops: true},
	"prometheus-metrics": {sha256: "4f70d9c846b1b62802686029638504ea4436018f36ee4db5cf307b9ebb4524f4",
		requests: 2, name: "Prometheus Metrics - Detect", severity: "medium", stops: true},
	"server-status": {sha256: "540d4cc923eb76f1291b5f2e33a4aabda9c2c1f44ad2c58576bcbd4cfe755950",
		requests: 1, name: "Server Status Panel - Detect", severity: "info"},
	"svn-wc-db": {sha256: "727fc0f9c77e03494caa8fe4affffe6c88bb5ac84506345ddfd3ce62c962a056",
		requests: 2, name: "SVN wc.db File Exposure", severity: "medium", stops: true},
	"swagger-api": {sha256: "cec7f8c8ec22fb44852701c360c960e1c71ee8292f197750a34eb1408ae5a911",
		requests: 64, name: "Public Swagger API - Detect", severity: "info", stops: true},
}

// requestsPerURL is what one scan of one URL sends at most.
func requestsPerURL() int {
	n := 0
	for _, t := range pinnedTemplates {
		n += t.requests
	}
	return n
}

// templateSetDigest names the reviewed set in one value.
func templateSetDigest() string {
	ids := make([]string, 0, len(pinnedTemplates))
	for id := range pinnedTemplates {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	h := sha256.New()
	for _, id := range ids {
		h.Write([]byte(id + " " + pinnedTemplates[id].sha256 + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// writeTemplates puts exactly the pinned templates in a new private directory.
func writeTemplates() (_ string, _ func(), failed error) {
	tmp, err := os.MkdirTemp("", "ig-templates-*") // mode 0700
	if err != nil {
		return "", nil, err
	}
	remove := func() { _ = os.RemoveAll(tmp) }
	defer func() {
		if failed != nil {
			remove()
		}
	}()
	dir, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		return "", nil, err
	}
	for id, pin := range pinnedTemplates {
		raw, err := templateFiles.ReadFile("templates/" + id + ".yaml")
		if err != nil {
			return "", nil, err
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != pin.sha256 {
			return "", nil, errors.New("embedded template differs from the reviewed one")
		}
		if err := os.WriteFile(filepath.Join(dir, id+".yaml"), raw, 0o600); err != nil {
			return "", nil, err
		}
	}
	return dir, remove, nil
}
