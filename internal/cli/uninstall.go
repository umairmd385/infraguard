package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/umairmd385/infraguard/internal/output"
)

// suggest returns the command a mistyped word most likely meant, or "". The
// word itself is never printed: it may be anything, including a secret.
func suggest(word string) string {
	best, bestDist := "", 2
	if len(word) >= 6 {
		bestDist = 3
	}
	for _, d := range commandDocs {
		if n := distance(word, d.Name); n < bestDist {
			best, bestDist = d.Name, n
		}
	}
	return best
}

// distance is the edit distance, counting a swap of neighbours as one edit.
func distance(a, b string) int {
	if len(a) > 32 {
		return len(a)
	}
	before, prev := make([]int, len(b)+1), make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], before[j-2]+1)
			}
		}
		before, prev = prev, cur
	}
	return prev[len(b)]
}

// uninstall removes the running binary and nothing else: workspaces hold
// reports and audit ledgers, which only their owner should delete.
func uninstall(env Env, out, diag *output.Sink) int {
	if env.Executable == nil {
		diag.Line("uninstall: the path of this binary is unavailable")
		return ExitInternal
	}
	path, err := env.Executable()
	if err != nil || filepath.Base(path) != "infraguard" {
		diag.Line("uninstall: this binary is not named infraguard; remove it yourself")
		return ExitInternal
	}
	if err := os.Remove(path); err != nil {
		diag.Line("uninstall: %s", err)
		return ExitInternal
	}
	out.Line("removed %s", path)
	if home, ok := env.LookupEnv("HOME"); ok && filepath.IsAbs(home) {
		removeCompletions(home, out)
		for _, dir := range []string{"infraguard-workspace", "infraguard-workspaces", ".config/infraguard", "infraguard-config"} {
			p := filepath.Join(home, dir)
			if _, err := os.Lstat(p); err == nil {
				out.Line("kept %s", p)
			}
		}
	}
	out.Line("Workspaces hold reports and audit logs. Delete them yourself if you no longer need them, including any made with --dir.")
	return ExitOK
}

// removeCompletions deletes the completion files that hold our own script, in
// the two places the installer writes them.
func removeCompletions(home string, out *output.Sink) {
	for shell, name := range map[string]string{
		"bash": ".local/share/bash-completion/completions/infraguard",
		"fish": ".config/fish/completions/infraguard.fish",
	} {
		p := filepath.Join(home, name)
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<16 {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil || !strings.HasPrefix(string(data), "# "+shell+" completion for infraguard\n") {
			continue
		}
		if os.Remove(p) == nil {
			out.Line("removed %s", p)
		}
	}
}
