package passive

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/umairmd385/infraguard/internal/sandbox"
)

// BinAdapter adapts manifest-verified external passive CLI tools inside M3-S.
type BinAdapter struct {
	tool string
}

// EgressCapabilityForPassive declares the mandatory provider relay containment
// contract for isolated passive discovery binaries (SEC-REV-03).
func EgressCapabilityForPassive() sandbox.EgressCapability {
	return sandbox.EgressCapability{
		Transport:          "provider-https-relay",
		ProxyMechanism:     "loopback-bridge",
		DNSBehavior:        "proxy-enforced",
		RedirectPolicy:     "disabled",
		RequiresProxyProof: true,
	}
}

func (a BinAdapter) Describe() Descriptor {
	return Descriptor{ID: "discovery." + a.tool, Provider: a.tool, Class: "passive", Version: "1", Binary: true}
}

func (a BinAdapter) findVerifiedEntry(req Request) (sandbox.Entry, string, string) {
	m, err := sandbox.EmbeddedManifest()
	if err != nil {
		return sandbox.Entry{}, "", "binary_unavailable"
	}
	return sandbox.LookupVerifiedBinary(m, a.tool, "passive", req.BinSearchDirs)
}

func (a BinAdapter) Preflight(req Request) (bool, string, error) {
	_, _, status := a.findVerifiedEntry(req)
	if status != "enabled" {
		return false, status, nil
	}
	if req.Runner == nil {
		return false, "", errors.New("missing sandbox runner")
	}
	return true, "", nil
}

func (a BinAdapter) Plan(req Request, _ int, _ string) (PlanStep, error) {
	entry, path, status := a.findVerifiedEntry(req)
	if status != "enabled" {
		return PlanStep{}, errors.New("binary unavailable or disabled before plan")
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
	spec := sandbox.Spec{
		CheckID:  a.Describe().ID,
		Entry:    step.Entry,
		HostPath: step.HostBinary,
		Flags:    step.Flags,
		DataArgs: step.DataArgs,
	}
	if req.EgressSocket != "" {
		spec.EgressSocket = req.EgressSocket
		spec.EgressCapability = EgressCapabilityForPassive()
	}
	res, err := req.Runner.Run(ctx, spec)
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
