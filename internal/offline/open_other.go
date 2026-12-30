//go:build !linux && !darwin

package offline

import "os"

const supported = false

func openRootFile(*os.Root, string) (*os.File, error) { return nil, ErrInput }
func openFile(string) (*os.File, error)               { return nil, ErrInput }
