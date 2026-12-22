package hostname

import "strings"

// DeclaredParents lists the parent domains of name that are themselves
// declared, nearest first. It stops at the first parent that is not, since that
// level could hold a policy of its own, and never returns a single label.
func DeclaredParents(name string, declared []string) []string {
	var out []string
	for {
		_, parent, ok := strings.Cut(name, ".")
		if !ok || !strings.Contains(parent, ".") || !listed(declared, parent) {
			return out
		}
		out, name = append(out, parent), parent
	}
}

func listed(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}
