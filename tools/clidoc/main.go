// Command clidoc generates or verifies docs/reference/CLI-REFERENCE.md directly from internal/cli command metadata.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"github.com/umairmd385/infraguard/internal/cli"
)

func main() {
	outPath := flag.String("out", "", "write Markdown CLI reference to FILE (defaults to stdout)")
	checkPath := flag.String("check", "", "verify FILE matches generated CLI reference")
	flag.Parse()

	rendered := []byte(cli.RenderMarkdownDocs())
	if *checkPath != "" {
		existing, err := os.ReadFile(*checkPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "clidoc: read %s: %v\n", *checkPath, err)
			os.Exit(1)
		}
		if !bytes.Equal(existing, rendered) {
			fmt.Fprintf(os.Stderr, "clidoc: %s is out of date; run: go run ./tools/clidoc -out %s\n", *checkPath, *checkPath)
			os.Exit(1)
		}
		return
	}
	if *outPath == "" {
		_, _ = os.Stdout.Write(rendered)
		return
	}
	if err := os.WriteFile(*outPath, rendered, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "clidoc: write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
}
