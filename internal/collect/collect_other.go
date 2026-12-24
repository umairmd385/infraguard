//go:build !unix

package collect

import (
	"context"
	"io"
)

func run(context.Context, Options, []byte, []string, []string, io.Writer) ([]byte, error) {
	return nil, ErrUnsupported
}
