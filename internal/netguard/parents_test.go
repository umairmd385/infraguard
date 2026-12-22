package netguard

import (
	"slices"
	"testing"

	"github.com/umairmd385/infraguard/internal/hostname"
)

func TestOnlyDeclaredDMARCParentsArePermitted(t *testing.T) {
	declared := []string{"example.com", "b.example.com", "com"}
	if got := hostname.DeclaredParents("a.b.example.com", declared); !slices.Equal(got, []string{"b.example.com", "example.com"}) {
		t.Fatalf("parents = %v", got)
	}
	if got := hostname.DeclaredParents("example.com", declared); len(got) != 0 {
		t.Fatalf("a bare suffix is never a parent: %v", got)
	}
	allowed := permitted("email", "a.b.example.com", nil, nil, []string{"b.example.com"})
	if !allowed("dns:_dmarc.b.example.com:TXT") || allowed("dns:_dmarc.example.com:TXT") ||
		allowed("dns:b.example.com:TXT") || allowed("dns:_dmarc.b.example.com:MX") {
		t.Fatal("only the _dmarc TXT of a declared parent may be queried")
	}
}
