// Package hostname implements the canonicalisation rules of SAFETY-CONTRACT.
package hostname

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

var errInvalid = errors.New("not a valid hostname")

// Canonical returns the lowercase ASCII form of a hostname, or an error. It
// never echoes the input.
func Canonical(in string) (string, error) {
	if in == "" || len(in) > 1024 || strings.ContainsAny(in, " %@:/\\[]*_?#") {
		return "", errInvalid
	}
	ascii, err := idna.Lookup.ToASCII(in)
	if err != nil {
		return "", errInvalid
	}
	name := strings.TrimSuffix(strings.ToLower(ascii), ".")
	if name == "" || len(name) > 253 {
		return "", errInvalid
	}
	// The result must be a name in its own right: converting some compatibility
	// characters yields labels that are refused once encoded.
	if again, err := idna.Lookup.ToASCII(name); err != nil || again != name {
		return "", errInvalid
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", errInvalid
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !validLabel(l) {
			return "", errInvalid
		}
	}
	// Legacy inet_aton forms end in a decimal or hexadecimal number.
	if numeric(labels[len(labels)-1]) {
		return "", errInvalid
	}
	return name, nil
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func numeric(l string) bool {
	digits := "0123456789"
	if rest, ok := strings.CutPrefix(l, "0x"); ok {
		l, digits = rest, "0123456789abcdef"
	}
	return strings.Trim(l, digits) == ""
}
