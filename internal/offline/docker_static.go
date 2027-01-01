package offline

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
)

var dockerVariable = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))`)
var dockerName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var dockerHere = regexp.MustCompile(`(?:^|[ \t])<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*$`)

// docker evaluates a bounded subset of Dockerfile syntax. It never invokes a
// builder or interprets RUN content. Unsupported expansions make coverage partial.
func (a *assessor) docker(path string, data []byte) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), MaxFile)
	global := map[string]string{}
	var args, env map[string]string
	type stage struct{ args, env map[string]string }
	stages := map[string]stage{}
	line := 0
	expand := func(s string, vars map[string]string) (string, bool) {
		ok := true
		out := dockerVariable.ReplaceAllStringFunc(s, func(m string) string {
			g := dockerVariable.FindStringSubmatch(m)
			k := g[1]
			if k == "" {
				k = g[2]
			}
			v, found := vars[k]
			if !found {
				ok = false
			}
			return v
		})
		return out, ok && !strings.Contains(out, "$")
	}
	for sc.Scan() {
		line++
		start := line
		text := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(strings.ToLower(text), "# escape=") && text != "# escape=\\" {
			a.Incomplete = true
			return
		}
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		for strings.HasSuffix(text, "\\") {
			text = strings.TrimSuffix(text, "\\")
			if !sc.Scan() {
				a.Incomplete = true
				return
			}
			line++
			text += strings.TrimSpace(sc.Text())
			if line-start > 64 || len(text) > MaxFile {
				a.Incomplete = true
				return
			}
		}
		fields := strings.Fields(text)
		if len(fields) < 2 {
			a.Incomplete = true
			continue
		}
		op := strings.ToUpper(fields[0])
		if strings.Contains(text, "<<") {
			m := dockerHere.FindStringSubmatch(text)
			if m == nil || op != "RUN" && op != "COPY" {
				a.Incomplete = true
				return
			}
			found := false
			for sc.Scan() {
				line++
				v := sc.Text()
				if m[1] == "-" {
					v = strings.TrimLeft(v, "\t")
				}
				if v == m[2] {
					found = true
					break
				}
			}
			if !found {
				a.Incomplete = true
				return
			}
			continue
		}
		switch op {
		case "FROM":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "--") {
				i++
			}
			if i >= len(fields) {
				a.Incomplete = true
				continue
			}
			image, ok := expand(fields[i], global)
			if !ok {
				a.Incomplete = true
			} else if _, inherited := stages[strings.ToLower(image)]; image != "scratch" && !inherited && !digest.MatchString(image) {
				a.add("iac-docker-mutable", path, start)
			}
			args, env = map[string]string{}, map[string]string{}
			if parent, inherited := stages[strings.ToLower(image)]; ok && inherited {
				for k, v := range parent.args {
					args[k] = v
				}
				for k, v := range parent.env {
					env[k] = v
				}
			}
			if i+2 < len(fields) && strings.EqualFold(fields[i+1], "as") {
				stages[strings.ToLower(fields[i+2])] = stage{args, env}
			}
		case "ARG":
			k, v, has := strings.Cut(fields[1], "=")
			if !dockerName.MatchString(k) || len(fields) != 2 {
				a.Incomplete = true
				continue
			}
			dst := args
			if args == nil {
				dst = global
			}
			if has {
				if strings.ContainsAny(v, "\"'") {
					a.Incomplete = true
					continue
				}
				x, ok := expand(v, dst)
				if !ok {
					a.Incomplete = true
					continue
				}
				dst[k] = x
			} else if args != nil {
				if x, ok := global[k]; ok {
					dst[k] = x
				}
			}
		case "ENV":
			if args == nil {
				a.Incomplete = true
				continue
			}
			vars := map[string]string{}
			for k, v := range args {
				vars[k] = v
			}
			for k, v := range env {
				vars[k] = v
			}
			for _, pair := range fields[1:] {
				k, v, ok := strings.Cut(pair, "=")
				if !ok || !dockerName.MatchString(k) || strings.ContainsAny(v, "\"'") {
					a.Incomplete = true
					continue
				}
				x, ok := expand(v, vars)
				if !ok {
					a.Incomplete = true
					continue
				}
				env[k] = x
			}
		case "USER":
			vars := map[string]string{}
			for k, v := range args {
				vars[k] = v
			}
			for k, v := range env {
				vars[k] = v
			}
			user, ok := expand(fields[1], vars)
			if !ok || len(fields) != 2 {
				a.Incomplete = true
				continue
			}
			user, _, _ = strings.Cut(user, ":")
			if user == "root" || user == "0" {
				a.add("iac-docker-root", path, start)
			}
		}
	}
	if sc.Err() != nil {
		a.Incomplete = true
	}
}
