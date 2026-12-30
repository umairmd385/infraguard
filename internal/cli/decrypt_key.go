package cli

import "strings"

// extractDecryptKey removes the optional private key file argument from
// commands that can verify and render confidential runs.
func extractDecryptKey(args []string) ([]string, string, bool) {
	out := []string{args[0]}
	var key string
	for i := 1; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		if name != "--decrypt-key" {
			out = append(out, args[i])
			continue
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if key != "" || value == "" || strings.HasPrefix(value, "--") {
			return nil, "", false
		}
		key = value
	}
	return out, key, true
}
