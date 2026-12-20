package output

import (
	"regexp"
	"strings"
)

var promptInjectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?\b`),
	regexp.MustCompile(`(?i)\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\b`),
	regexp.MustCompile(`(?i)\b(?:override|forget)\s+(?:system\s+)?instructions?\b`),
	regexp.MustCompile(`(?i)\bsystem\s+prompt\b`),
	regexp.MustCompile(`(?i)\bdo\s+not\s+(?:report|flag|mention)\s+this\b`),
	regexp.MustCompile(`(?i)</?(?:system|instructions?|prompt|assistant|tool_call|developer)>`),
}

// HasPromptInjection reports whether s contains recognizable indirect prompt
// injection / instruction-override markers from untrusted target text.
func HasPromptInjection(s string) bool {
	cleaned := Clean(s)
	for _, re := range promptInjectionPatterns {
		if re.MatchString(cleaned) {
			return true
		}
	}
	return false
}

// SanitizeUntrusted normalizes target-derived text for downstream machine or AI
// triage: redacts secrets, cleans control runes, flags instruction-override
// attempts, and neutralizes XML-like instruction tag delimiters.
func SanitizeUntrusted(s string) (sanitized string, flagged bool) {
	cleaned := Redact(Clean(s))
	flagged = HasPromptInjection(cleaned)
	if !flagged {
		return cleaned, false
	}
	neutral := strings.NewReplacer("<", "[", ">", "]").Replace(cleaned)
	return "[UNTRUSTED_TARGET_DATA_FLAGGED] " + neutral, true
}
