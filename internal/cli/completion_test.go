package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompletion(t *testing.T) {
	for _, shell := range shells {
		var out, diag bytes.Buffer
		if code := Run([]string{"completion", shell}, &out, &diag, Env{LookupEnv: func(string) (string, bool) { return "", false }}); code != ExitOK {
			t.Fatalf("%s: exit %d: %s", shell, code, diag.String())
		}
		for _, c := range commandDocs {
			if !strings.Contains(out.String(), c.Name) {
				t.Errorf("%s lacks command %s", shell, c.Name)
			}
		}
		// A shell that is not installed is not checked; skipping would fail the harness.
		if path, err := exec.LookPath(shell); err == nil {
			file := filepath.Join(t.TempDir(), "c")
			if err := os.WriteFile(file, out.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			if msg, err := exec.Command(path, "-n", file).CombinedOutput(); err != nil {
				t.Errorf("%s -n: %v: %s", shell, err, msg)
			}
		}
	}
	for _, args := range [][]string{{"completion"}, {"completion", "powershell"}, {"completion", "bash", "x"}} {
		if _, ok := parse(args); ok {
			t.Errorf("%q was accepted", args)
		}
	}
}

func TestBashCompletionOffers(t *testing.T) {
	for line, want := range map[string]string{
		"re":               "report",
		"report --format ": "html sarif",
		"audit --no":       "--no-exceptions",
		"completion z":     "zsh",
		"help disc":        "discover-script",
		"report --input ":  "",
		"init --scan-":     "--scan-domain --scan-port",
	} {
		script := completionScript("bash") + `
read -ra COMP_WORDS <<<"infraguard $1"
[[ $1 == *' ' ]] && COMP_WORDS+=('')
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_infraguard
echo "${COMPREPLY[*]}"`
		out, err := exec.Command("bash", "-c", script, "bash", line).Output()
		if got := strings.TrimSpace(string(out)); err != nil || got != want {
			t.Errorf("%q: got %q (%v), want %q", line, got, err, want)
		}
	}
}

func TestVersionName(t *testing.T) {
	for _, c := range []struct {
		built, module string
		vcs           bool
		want          string
	}{
		{"v0.1.2", "v0.9.0", false, "v0.1.2"},
		{"dev", "v0.1.2", false, "v0.1.2"},
		{"dev", "v0.1.3-0.20260101000000-abcdefabcdef", true, "dev"},
		{"dev", "(devel)", false, "dev"},
		{"dev", "", false, "dev"},
	} {
		if got := versionName(c.built, c.module, c.vcs); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}
