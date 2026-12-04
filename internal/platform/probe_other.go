//go:build !linux

package platform

import "errors"

var errUnsupported = errors.New("not available on this platform")

func probeOpenat2() error { return errUnsupported }
func probeRename() error  { return errUnsupported }
func probeModes() error   { return errUnsupported }
