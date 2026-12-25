package cli

import "testing"

func TestUnsafeFolderIsNamed(t *testing.T) {
	for msg, want := range map[string]string{
		"x: a directory in the path is writable by other users or has another owner (level 2 below /) (more)": "/home/u",
		"... (level 0 below /)": "/",
		"some other error":      "",
		"(level 9 below /)":     "",
	} {
		if got := unsafeFolder(msg, "/home/u/work"); got != want {
			t.Errorf("%q: %q, want %q", msg, got, want)
		}
	}
}
