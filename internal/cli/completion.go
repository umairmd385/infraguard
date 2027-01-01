package cli

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/umairmd385/infraguard/internal/output"
)

var shells = []string{"bash", "zsh", "fish"}

var formatValues = regexp.MustCompile(`--format ([a-z]+(?:\|[a-z]+)+)`)

// completionSpec is what one command offers, taken from commandDocs.
type completionSpec struct {
	name    string
	flags   []string // every flag, with --help
	valued  []string // flags followed by a value
	formats string   // space-separated values of --format
	words   string   // positional words
}

func completionSpecs() []completionSpec {
	var names []string
	for _, c := range commandDocs {
		names = append(names, c.Name)
	}
	specs := make([]completionSpec, 0, len(commandDocs))
	for _, c := range commandDocs {
		s := completionSpec{name: c.Name}
		for _, f := range c.Flags {
			flag, _, valued := strings.Cut(f.Name, " ")
			s.flags = append(s.flags, flag)
			if valued {
				s.valued = append(s.valued, flag)
			}
		}
		if m := formatValues.FindStringSubmatch(c.Synopsis); m != nil {
			s.formats = strings.ReplaceAll(m[1], "|", " ")
		}
		if c.Name == "assess" {
			s.formats = "json sarif html markdown csv junit jsonl"
		}
		switch c.Name {
		case "help":
			s.words = strings.Join(names, " ")
		case "completion":
			s.words = strings.Join(shells, " ")
			s.flags = append(s.flags, "--help")
		case "policy":
			s.words = "validate"
			s.flags = append(s.flags, "--help")
		case "vault":
			s.words = "init rotate status retire recover open-export"
			s.flags = append(s.flags, "--help")
		default:
			s.flags = append(s.flags, "--help")
		}
		specs = append(specs, s)
	}
	return specs
}

func completionScript(shell string) string {
	specs := completionSpecs()
	var b strings.Builder
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.name
	}
	all := strings.Join(names, " ")
	// values lists the case arms for the word after a flag, for bash and zsh.
	values := func(format, files string) {
		for _, s := range specs {
			var other []string
			for _, f := range s.valued {
				if f == "--format" && s.formats != "" {
					fmt.Fprintf(&b, format, s.name, s.formats)
					continue
				}
				other = append(other, "'"+s.name+" "+f+"'")
			}
			if len(other) > 0 {
				fmt.Fprintf(&b, files, strings.Join(other, "|"))
			}
		}
	}
	switch shell {
	case "bash":
		b.WriteString("# bash completion for infraguard\n_infraguard() {\n" +
			"  local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"${COMP_WORDS[COMP_CWORD-1]}\" cmd=\"${COMP_WORDS[1]}\" words=\n" +
			"  COMPREPLY=()\n  if [ \"$COMP_CWORD\" -eq 1 ]; then\n")
		fmt.Fprintf(&b, "    COMPREPLY=($(compgen -W '%s' -- \"$cur\"))\n    return\n  fi\n  case \"$cmd $prev\" in\n", all)
		values("    '%s --format') COMPREPLY=($(compgen -W '%s' -- \"$cur\")); return ;;\n", "    %s) return ;;\n")
		b.WriteString("  esac\n  case \"$cmd\" in\n")
		for _, s := range specs {
			fmt.Fprintf(&b, "    %s) words='%s' ;;\n", s.name, strings.TrimSpace(strings.Join(s.flags, " ")+" "+s.words))
		}
		// -o default falls back to file names when nothing here matches.
		b.WriteString("  esac\n  COMPREPLY=($(compgen -W \"$words\" -- \"$cur\"))\n}\ncomplete -o default -F _infraguard infraguard\n")
	case "zsh":
		b.WriteString("#compdef infraguard\n_infraguard() {\n  if (( CURRENT == 2 )); then\n")
		fmt.Fprintf(&b, "    compadd -- %s\n    return\n  fi\n  case \"$words[2] $words[CURRENT-1]\" in\n", all)
		values("    '%s --format') compadd -- %s; return ;;\n", "    %s) _files; return ;;\n")
		b.WriteString("  esac\n  case \"$words[2]\" in\n")
		for _, s := range specs {
			if words := strings.TrimSpace(strings.Join(s.flags, " ") + " " + s.words); words != "" {
				fmt.Fprintf(&b, "    %s) compadd -- %s ;;\n", s.name, words)
			}
		}
		b.WriteString("    *) _files ;;\n  esac\n}\n" +
			"if [[ $funcstack[1] == _infraguard ]]; then _infraguard \"$@\"; else compdef _infraguard infraguard; fi\n")
	case "fish":
		b.WriteString("# fish completion for infraguard\ncomplete -c infraguard -f\n")
		fmt.Fprintf(&b, "complete -c infraguard -n __fish_use_subcommand -a '%s'\n", all)
		for _, s := range specs {
			on := fmt.Sprintf("complete -c infraguard -n '__fish_seen_subcommand_from %s'", s.name)
			valued := " " + strings.Join(s.valued, " ") + " "
			for _, f := range s.flags {
				arg := ""
				switch {
				case f == "--format" && s.formats != "":
					arg = " -x -a '" + s.formats + "'"
				case strings.Contains(valued, " "+f+" "):
					arg = " -r -F"
				}
				fmt.Fprintf(&b, "%s -l %s%s\n", on, strings.TrimPrefix(f, "--"), arg)
			}
			if s.words != "" {
				fmt.Fprintf(&b, "%s -a '%s'\n", on, s.words)
			}
		}
	}
	return b.String()
}

// completion prints a shell completion script. It writes no file.
func completion(shell string, stdout io.Writer, diag *output.Sink) int {
	if _, err := io.WriteString(stdout, completionScript(shell)); err != nil {
		diag.Line("internal error: output could not be written")
		return ExitInternal
	}
	return ExitOK
}
