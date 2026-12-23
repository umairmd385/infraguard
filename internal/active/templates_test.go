package active

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Request keys that change what is sent, or where to, or that run code.
var allowedRequestKeys = []string{"method", "path", "payloads", "headers", "matchers", "matchers-condition",
	"extractors", "stop-at-first-match", "max-size"}

var variable = regexp.MustCompile(`\{\{[^}]*\}\}`)

// ruleViolation says why a template is not admissible, or "". It also counts the
// requests the template makes and reports whether some need a domain name.
func ruleViolation(raw []byte) (violation string, requests int, needsName bool) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "not yaml", 0, false
	}
	for key := range doc {
		if key != "id" && key != "info" && key != "http" { // no code, headless, flow, dns, javascript, variables...
			return "top-level key " + key, 0, false
		}
	}
	blocks, _ := doc["http"].([]any)
	if len(blocks) == 0 {
		return "no http requests", 0, false
	}
	if !regexp.MustCompile(`(?m)^# digest: [0-9a-f:]+\s*$`).Match(raw) {
		return "no signature digest", 0, false
	}
	for _, b := range blocks {
		req, ok := b.(map[string]any)
		if !ok {
			return "request is not a mapping", 0, false
		}
		for key := range req {
			if !slices.Contains(allowedRequestKeys, key) {
				return "request key " + key, 0, false
			}
		}
		if m, _ := req["method"].(string); m != "GET" && m != "HEAD" {
			return "method " + m, 0, false
		}
		if h, set := req["headers"]; set {
			headers, _ := h.(map[string]any)
			for name := range headers {
				if name != "Accept" {
					return "header " + name, 0, false
				}
			}
		}
		paths, _ := req["path"].([]any)
		var payloads []any
		if p, set := req["payloads"]; set {
			lists, _ := p.(map[string]any)
			if len(lists) != 1 || len(paths) != 1 {
				return "payloads must be one inline list for one path", 0, false
			}
			for name, v := range lists {
				if payloads, ok = v.([]any); !ok || paths[0] != "{{BaseURL}}{{"+name+"}}" {
					return "payload file, or a payload that is not the whole path", 0, false
				}
			}
			for _, v := range payloads {
				s, _ := v.(string)
				if !strings.HasPrefix(s, "/") {
					return "payload is not a path", 0, false
				}
				for _, name := range variable.FindAllString(s, -1) {
					if name != "{{DN}}" && name != "{{SD}}" {
						return "variable " + name, 0, false
					}
					needsName = true
				}
			}
			requests += len(payloads)
			continue
		}
		for _, v := range paths {
			s, _ := v.(string)
			rest, found := strings.CutPrefix(s, "{{BaseURL}}")
			if !found || rest != "" && !strings.HasPrefix(rest, "/") || variable.MatchString(rest) {
				return "path " + s, 0, false
			}
		}
		requests += len(paths)
	}
	return "", requests, needsName
}

func TestRuleRejectsUnsafeTemplates(t *testing.T) {
	const ok = "id: a\ninfo: {name: a}\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/x']\n# digest: 0a:1b\n"
	if why, n, _ := ruleViolation([]byte(ok)); why != "" || n != 1 {
		t.Fatalf("admissible template refused: %q %d", why, n)
	}
	for name, edit := range map[string][2]string{
		"post":           {"method: GET", "method: POST"},
		"body":           {"method: GET", "method: GET\n    body: x"},
		"raw":            {"method: GET", "method: GET\n    raw: ['GET / HTTP/1.1']"},
		"redirects":      {"method: GET", "method: GET\n    redirects: true"},
		"attack":         {"method: GET", "method: GET\n    attack: clusterbomb"},
		"unsafe":         {"method: GET", "method: GET\n    unsafe: true"},
		"credentials":    {"method: GET", "method: GET\n    headers: {Authorization: x}"},
		"code":           {"http:", "code: []\nhttp:"},
		"headless":       {"http:", "headless: []\nhttp:"},
		"flow":           {"http:", "flow: http()\nhttp:"},
		"interactsh":     {"{{BaseURL}}/x", "{{BaseURL}}/x?u={{interactsh-url}}"},
		"other host":     {"{{BaseURL}}/x", "http://example.org/x"},
		"host suffix":    {"{{BaseURL}}/x", "{{BaseURL}}.example.org"},
		"payload file":   {"path: ['{{BaseURL}}/x']", "path: ['{{BaseURL}}{{p}}']\n    payloads: {p: /tmp/words.txt}"},
		"unsigned":       {"# digest: 0a:1b", ""},
		"not only http":  {"http:", "dns: []\nhttp:"},
		"payload scheme": {"path: ['{{BaseURL}}/x']", "path: ['{{BaseURL}}{{p}}']\n    payloads: {p: ['@evil.example']}"},
	} {
		if why, _, _ := ruleViolation([]byte(strings.Replace(ok, edit[0], edit[1], 1))); why == "" {
			t.Errorf("%s: admitted", name)
		}
	}
}

// Every embedded template meets the rules, is pinned by digest, and what the
// parser expects of it is what the file says.
func TestEmbeddedTemplatesMeetTheRulesAndAreePinned(t *testing.T) {
	files, err := filepath.Glob("templates/*.yaml")
	if err != nil || len(files) != len(pinnedTemplates) || len(files) != 13 {
		t.Fatalf("%d files, %d pinned: %v", len(files), len(pinnedTemplates), err)
	}
	seen := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			ID   string
			Info struct{ Name, Severity string }
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if seen[doc.ID] || doc.ID+".yaml" != filepath.Base(file) {
			t.Errorf("%s: id %q is repeated or not the file name", file, doc.ID)
		}
		seen[doc.ID] = true
		why, requests, needsName := ruleViolation(raw)
		if why != "" {
			t.Errorf("%s: %s", file, why)
		}
		stops := regexp.MustCompile(`(?m)^    stop-at-first-match: true$`).Match(raw)
		sum := sha256.Sum256(raw)
		pin, ok := pinnedTemplates[doc.ID]
		want := pinnedTemplate{sha256: hex.EncodeToString(sum[:]), requests: requests, needsName: needsName,
			name: doc.Info.Name, severity: doc.Info.Severity, stops: stops}
		if !ok || pin != want {
			t.Errorf("%s: pinned %+v, file has %+v", doc.ID, pin, want)
		}
		if embedded, err := templateFiles.ReadFile(file); err != nil || string(embedded) != string(raw) {
			t.Errorf("%s is not embedded as it is: %v", file, err)
		}
	}
}

func TestTemplatesAreWrittenPrivately(t *testing.T) {
	dir, remove, err := writeTemplates()
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("directory: %v %v", st.Mode(), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(pinnedTemplates) {
		t.Fatalf("%d entries: %v", len(entries), err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.Mode().Perm() != 0o600 || !strings.HasSuffix(e.Name(), ".yaml") {
			t.Errorf("%s: %v %v", e.Name(), info.Mode(), err)
		}
	}
	remove()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("not removed: %v", err)
	}
}
