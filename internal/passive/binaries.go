package passive

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/umairmd385/infraguard/internal/sandbox"
)

// BinAdapter adapts manifest-verified external passive CLI tools inside M3-S.
type BinAdapter struct {
	tool string
}

func (a BinAdapter) Describe() Descriptor {
	return Descriptor{ID: "discovery." + a.tool, Provider: a.tool, Class: "passive", Version: "1", Binary: true}
}

func (a BinAdapter) findVerifiedEntry(req Request) (sandbox.Entry, string, bool) {
	m, err := sandbox.EmbeddedManifest()
	if err != nil {
		return sandbox.Entry{}, "", false
	}
	plat := runtime.GOOS + "/" + runtime.GOARCH
	for _, e := range m.Entries {
		if e.Name != a.tool || e.Platform != plat || e.Class != "passive" {
			continue
		}
		dirs := req.BinSearchDirs
		if len(dirs) == 0 {
			dirs = []string{"/usr/local/bin", "/usr/bin"}
		}
		for _, dir := range dirs {
			candidate := filepath.Join(dir, a.tool)
			if f, err := sandbox.VerifyBinary(e, candidate); err == nil {
				_ = f.Close()
				return e, candidate, true
			}
		}
	}
	return sandbox.Entry{}, "", false
}

func (a BinAdapter) Preflight(req Request) (bool, string, error) {
	if _, _, ok := a.findVerifiedEntry(req); !ok {
		return false, "binary_unavailable", nil
	}
	if req.Runner == nil {
		return false, "", errors.New("missing sandbox runner")
	}
	return true, "", nil
}

func (a BinAdapter) Plan(req Request, _ int, _ string) (PlanStep, error) {
	entry, path, ok := a.findVerifiedEntry(req)
	if !ok {
		return PlanStep{}, errors.New("binary disappeared before plan")
	}
	if err := sandbox.ValidateDataArg(req.Target); err != nil {
		return PlanStep{}, err
	}
	var flags []string
	switch a.tool {
	case "subfinder":
		flags = []string{"-silent", "-nc", "-d"}
	case "amass":
		flags = []string{"enum", "-passive", "-norecursive", "-d"}
	default:
		return PlanStep{}, errors.New("unsupported binary tool")
	}
	return PlanStep{
		Entry:      entry,
		HostBinary: path,
		Flags:      flags,
		DataArgs:   []string{req.Target},
	}, nil
}

func (a BinAdapter) Execute(ctx context.Context, req Request, step PlanStep) (int, []byte, bool, error) {
	res, err := req.Runner.Run(ctx, sandbox.Spec{
		Entry:    step.Entry,
		HostPath: step.HostBinary,
		Flags:    step.Flags,
		DataArgs: step.DataArgs,
	})
	if err != nil {
		if errors.Is(err, sandbox.ErrOutputLimit) {
			return res.ExitCode, res.Stdout, true, nil
		}
		return res.ExitCode, nil, false, err
	}
	return res.ExitCode, res.Stdout, res.Overflowed, nil
}

func (a BinAdapter) Parse(_ string, exitCode int, body []byte, truncated bool, remaining int) (ParsedPage, error) {
	if exitCode != 0 && !truncated {
		return ParsedPage{}, errBadProviderPayload
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	var names []string
	hitCap := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if len(names) >= remaining {
			hitCap = true
			break
		}
		names = append(names, line)
	}
	if err := sc.Err(); err != nil {
		return ParsedPage{}, err
	}
	partial := truncated || hitCap
	return ParsedPage{
		Names:   names,
		Partial: partial,
		Reason: func() string {
			if partial {
				return "provider_limit_reached"
			}
			return ""
		}(),
	}, nil
}
