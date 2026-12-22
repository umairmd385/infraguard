package infra

import "regexp"

// commandArgument is what may be placed in a command an operator is invited to
// paste: no spaces, quotes or shell metacharacters, and no leading '-' that a
// CLI would read as an option. Snapshot files are input, not trusted text.
var commandArgument = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._:/@+=,-]{0,255}$`)

// command returns text only if every value interpolated into it is safe.
func command(text string, values ...string) []string {
	for _, v := range values {
		if !commandArgument.MatchString(v) {
			return nil
		}
	}
	return []string{text}
}

// verification prefers the command, falling back to prose that names nothing.
func verification(prose, text string, values ...string) string {
	if c := command(text, values...); c != nil {
		return c[0]
	}
	return prose
}
