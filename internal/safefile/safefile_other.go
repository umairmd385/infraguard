//go:build !linux

package safefile

// Read refuses: no weaker fallback exists (ADR-0009, design gap G6).
func Read(string, int64) ([]byte, error) { return nil, ErrUnsupported }

// ReadSecret refuses on unsupported platforms.
func ReadSecret(string, int64) ([]byte, error) { return nil, ErrUnsupported }

// CheckOutputPath refuses on unsupported platforms.
func CheckOutputPath(string) error { return ErrUnsupported }

// OpenDir refuses on unsupported platforms.
func OpenDir(string) (int, error) { return -1, ErrUnsupported }

// ReadAt refuses on unsupported platforms.
func ReadAt(int, string, int64) ([]byte, error) { return nil, ErrUnsupported }

func ReadSecretAt(int, string, int64) ([]byte, error) { return nil, ErrUnsupported }

func WritePrivateFile(string, string, []byte) error { return ErrUnsupported }

func ListSubdirs(string) ([]string, error) { return nil, ErrUnsupported }
