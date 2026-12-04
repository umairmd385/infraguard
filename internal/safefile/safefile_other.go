//go:build !linux

package safefile

// Read refuses: no weaker fallback exists (ADR-0009, design gap G6).
func Read(string, int64) ([]byte, error) { return nil, ErrUnsupported }

// CheckNoSymlinks refuses on unsupported platforms.
func CheckNoSymlinks(string) error { return ErrUnsupported }
