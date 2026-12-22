//go:build !linux

package sandbox

import (
	"context"
	"fmt"
	"os"
)

func openSafeBinary(hostPath string) (*os.File, error) {
	if err := checkNoSymlinks(hostPath, false); err != nil {
		return nil, err
	}
	f, err := os.Open(hostPath)
	if err != nil {
		return nil, fmt.Errorf("%w: open binary: %v", ErrTampered, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: stat binary: %v", ErrTampered, err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: unsafe binary mode %#o", ErrTampered, st.Mode().Perm())
	}
	return f, nil
}

func runSandboxed(context.Context, Spec, *os.File, []string, []string, Limits) (Result, error) {
	return Result{}, ErrUnsupportedPlatform
}

// EnterInit is a no-op outside Linux namespaces.
func EnterInit([]string) (bool, int) { return false, 0 }

func proveContainment(context.Context, string) error { return ErrUnsupportedPlatform }
