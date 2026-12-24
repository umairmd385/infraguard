package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/umairmd385/infraguard/internal/cli"
)

func TestCLIReferenceIsUpToDate(t *testing.T) {
	want := []byte(cli.RenderMarkdownDocs())
	got, err := os.ReadFile("../../docs/reference/CLI-REFERENCE.md")
	if err != nil {
		t.Fatalf("read docs/reference/CLI-REFERENCE.md: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("docs/reference/CLI-REFERENCE.md is out of date; run: go run ./tools/clidoc -out docs/reference/CLI-REFERENCE.md")
	}
}
