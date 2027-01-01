// Package output is the only writer of user-visible text (SAFETY-CONTRACT, S11).
package output

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxLine is the largest line written, excluding the newline (RESOURCE-LIMITS).
const MaxLine = 1024

const mask = "[REDACTED]"

// Pattern redaction is a second layer: callers must not pass secrets in the
// first place. It cannot recognise every secret.
var patterns = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), mask},
	// Headers: everything after the scheme or name is sensitive. A scheme is
	// required because "authorization:" also starts our own messages.
	{regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|apikey|digest|negotiate|hmac|aws4-hmac-sha256)\b)[^\r\n]*`), "${1} " + mask},
	{regexp.MustCompile(`(?i)(cookie["']?\s*:\s*)[^\r\n]*`), "${1}" + mask},
	// key=value: a quoted value to its closing quote (or the end), otherwise
	// to the next delimiter, spaces included.
	{regexp.MustCompile(`(?is)(password|passwd|passphrase|secret|token|api[_-]?key|credential|signature|sig|session|auth|cookie)(["']?\s*[:=]\s*)("(?:\\.|[^"\\])*(?:"|\\?$)|'[^']*(?:'|$)|[^,;&\r\n]+)`), "${1}${2}" + mask},
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + mask},
	{regexp.MustCompile(`://[^/\s"']*@`), "://" + mask + "@"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), mask},
	{regexp.MustCompile(`\bsk-(?:proj|ant)-[A-Za-z0-9_-]{20,}\b`), mask},
	{regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`), mask},
}

// Provider token bodies may end in punctuation. Redact the complete body
// even when the surrounding filename has no word boundary.
var providerSecrets = regexp.MustCompile(`(?:glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})`)

var additionalSecrets = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b`)

// Redact masks recognisable secret shapes in exact pattern order.
func Redact(s string) string {
	hasColon := strings.IndexByte(s, ':') >= 0
	hasEq := strings.IndexByte(s, '=') >= 0
	if strings.Contains(s, "-----BEGIN ") {
		s = patterns[0].re.ReplaceAllString(s, patterns[0].with)
	}
	if hasColon || hasEq {
		s = patterns[1].re.ReplaceAllString(s, patterns[1].with)
	}
	if hasColon {
		s = patterns[2].re.ReplaceAllString(s, patterns[2].with)
	}
	if hasColon || hasEq {
		s = patterns[3].re.ReplaceAllString(s, patterns[3].with)
	}
	if containsASCIIFold(s, "bearer") {
		s = patterns[4].re.ReplaceAllString(s, patterns[4].with)
	}
	if hasColon && strings.Contains(s, "://") && strings.IndexByte(s, '@') >= 0 {
		s = patterns[5].re.ReplaceAllString(s, patterns[5].with)
	}
	if strings.Contains(s, "AKIA") || strings.Contains(s, "ASIA") {
		s = patterns[6].re.ReplaceAllString(s, patterns[6].with)
	}
	if strings.Contains(s, "sk-proj-") || strings.Contains(s, "sk-ant-") {
		s = patterns[7].re.ReplaceAllString(s, patterns[7].with)
	}
	if strings.Contains(s, "hf_") {
		s = patterns[8].re.ReplaceAllString(s, patterns[8].with)
	}
	if strings.Contains(s, "gh") || strings.Contains(s, "github_") || strings.Contains(s, "glpat-") || strings.Contains(s, "xox") || strings.Contains(s, "eyJ") {
		s = providerSecrets.ReplaceAllString(s, mask)
		s = additionalSecrets.ReplaceAllString(s, mask)
	}
	return s
}

func containsASCIIFold(s, sub string) bool {
	n := len(sub)
	if len(s) < n || n == 0 {
		return false
	}
	first := sub[0] | 0x20
	for i := 0; i <= len(s)-n; i++ {
		if s[i]|0x20 == first && strings.EqualFold(s[i:i+n], sub) {
			return true
		}
	}
	return false
}

// Clean replaces control, format and invalid characters so text cannot drive a
// terminal or forge extra lines.
func Clean(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return strings.Map(func(r rune) rune {
				if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
					return ' '
				}
				return r
			}, s)
		}
	}
	return s
}

type document struct{ w io.Writer }

// Document wraps w for whole documents (HTML, JSON): control, format and
// invalid characters are replaced as Clean does, but newlines and tabs stay.
// Each Write must hold complete runes. Secrets are redacted where findings and
// evidence are built, not here, since pattern redaction would break documents.
func Document(w io.Writer) io.Writer { return document{w} }

func (d document) Write(p []byte) (int, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			return ' '
		}
		return r
	}, string(p))
	n, err := io.WriteString(d.w, cleaned)
	if err == nil && n < len(cleaned) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Sink writes bounded, redacted, single lines and remembers the first failure.
type Sink struct {
	w   io.Writer
	err error
}

// New returns a Sink writing to w.
func New(w io.Writer) *Sink { return &Sink{w: w} }

// Err returns the first write failure, including a short write.
func (s *Sink) Err() error { return s.err }

// Line formats, sanitises and writes one line.
func (s *Sink) Line(format string, args ...any) {
	line := Redact(Clean(fmt.Sprintf(format, args...)))
	if len(line) > MaxLine {
		cut := MaxLine
		for cut > 0 && !utf8.RuneStart(line[cut]) {
			cut--
		}
		line = line[:cut]
	}
	line += "\n"
	n, err := io.WriteString(s.w, line)
	if err == nil && n < len(line) {
		err = io.ErrShortWrite
	}
	if s.err == nil {
		s.err = err
	}
}
