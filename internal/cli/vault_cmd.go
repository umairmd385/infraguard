package cli

import (
	"encoding/json"
	"io"
	"path/filepath"
	"strings"

	"github.com/umairmd385/infraguard/internal/output"
	"github.com/umairmd385/infraguard/internal/protection"
	"github.com/umairmd385/infraguard/internal/safefile"
)

type vaultFlags struct{ op, dir, id, in, out string }

func parseVault(args []string) (vaultFlags, bool) {
	var f vaultFlags
	if len(args) == 0 {
		return f, false
	}
	f.op = args[0]
	for i := 1; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		var dest *string
		switch name {
		case "--dir":
			dest = &f.dir
		case "--id":
			dest = &f.id
		case "--in":
			dest = &f.in
		case "--out":
			dest = &f.out
		default:
			return f, false
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if value == "" || strings.HasPrefix(value, "--") || *dest != "" {
			return f, false
		}
		*dest = value
	}
	if f.dir == "" {
		return f, false
	}
	switch f.op {
	case "init", "rotate", "status":
		return f, f.id == "" && f.in == "" && f.out == ""
	case "retire", "recover":
		return f, f.id != "" && f.in == "" && f.out == ""
	case "open-export":
		return f, f.id == "" && f.in != "" && f.out != ""
	}
	return f, false
}

func separateVaultOutput(vault, outputPath string) (string, bool) {
	v, err := safefile.Absolute(vault)
	if err != nil {
		return "", false
	}
	p, err := safefile.Absolute(outputPath)
	if err != nil || p == v || strings.HasPrefix(p, v+"/") {
		return "", false
	}
	return p, true
}

func runVault(f vaultFlags, out, diag *output.Sink) int {
	var err error
	switch f.op {
	case "init":
		err = protection.InitializeVault(f.dir)
	case "rotate":
		err = protection.RotateVault(f.dir)
	case "retire":
		err = protection.RetireVault(f.dir, f.id)
	case "recover":
		err = protection.RecoverVault(f.dir, f.id)
	case "status":
		var state protection.VaultInventory
		state, err = protection.InspectVault(f.dir)
		if err == nil {
			raw, e := json.Marshal(state)
			if e != nil {
				return ExitInternal
			}
			out.Line("%s", raw)
			return ExitOK
		}
	case "open-export":
		p, ok := separateVaultOutput(f.dir, f.out)
		if !ok {
			diag.Line("vault: output must be outside the vault")
			return ExitInvalid
		}
		keys, e := protection.VaultKeys(f.dir)
		if e != nil {
			diag.Line("vault: cannot open")
			return ExitInvalid
		}
		defer func() {
			for _, k := range keys {
				clear(k)
			}
		}()
		raw, e := safefile.Read(f.in, protection.MaxPlaintext+protection.StoredOverhead)
		if e != nil {
			diag.Line("vault: cannot read export")
			return ExitInvalid
		}
		key, e := protection.SelectStoredKey(raw, keys...)
		if e != nil {
			diag.Line("vault: export key unavailable")
			return ExitInvalid
		}
		plain, e := protection.OpenStored(key, "assessment-export", "assessment.json", raw)
		if e != nil {
			diag.Line("vault: export authentication failed")
			return ExitInvalid
		}
		defer clear(plain)
		if safefile.WritePrivateFile(filepath.Dir(p), filepath.Base(p), plain) != nil {
			diag.Line("vault: cannot create private output")
			return ExitInternal
		}
		return ExitOK
	default:
		return ExitInvalid
	}
	if err != nil {
		diag.Line("vault: operation refused; inspect the private vault and recovery guide")
		return ExitInvalid
	}
	out.Line("vault: %s completed", f.op)
	return ExitOK
}

// writeSealedAssessment writes a confidential presentation without exposing
// plaintext to stdout. The destination must be a new private file.
func writeSealedAssessment(vault, destination string, render func(io.Writer) error) error {
	p, ok := separateVaultOutput(vault, destination)
	if !ok {
		return protection.ErrVault
	}
	selected, err := protection.SelectVault(vault)
	if err != nil {
		return err
	}
	defer clear(selected.Key)
	var buf boundedExport
	if err = render(&buf); err != nil {
		clear(buf.data)
		return err
	}
	defer clear(buf.data)
	sealed, err := protection.SealStored(selected.Key, "assessment-export", "assessment.json", buf.data)
	if err != nil {
		return err
	}
	return safefile.WritePrivateFile(filepath.Dir(p), filepath.Base(p), sealed)
}

type boundedExport struct{ data []byte }

func (b *boundedExport) Write(p []byte) (int, error) {
	if len(p) > protection.MaxPlaintext-len(b.data) {
		return 0, protection.ErrProtected
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
