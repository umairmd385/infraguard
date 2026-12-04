package config

import "fmt"

// Kind says why a configuration was refused; the CLI maps it to an exit code.
type Kind int

// Kinds.
const (
	OK           Kind = iota
	Invalid           // invalid configuration or usage (exit 2)
	Unauthorized      // authorization required and not established (exit 3)
	Unsupported       // platform requirement unmet (exit 6)
)

// Error describes a refusal. Msg and Field never contain configured values.
type Error struct {
	Kind  Kind
	Field string
	Line  int
	Msg   string
}

func (e *Error) Error() string {
	s := e.Msg
	if e.Line > 0 {
		s = fmt.Sprintf("line %d: %s", e.Line, s)
	}
	if e.Field != "" {
		s = e.Field + ": " + s
	}
	return s
}

func invalid(field string, line int, msg string) *Error {
	return &Error{Kind: Invalid, Field: field, Line: line, Msg: msg}
}
