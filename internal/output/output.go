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

// Redact masks recognisable secret shapes.
func Redact(s string) string {
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.with)
	}
	return s
}

// Clean replaces control, format and invalid characters so text cannot drive a
// terminal or forge extra lines.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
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
