package cli

import "strings"

// extractDecryptVault removes the optional vault selector before command parsing.
func extractDecryptVault(args []string) ([]string, string, bool) {
	out := []string{args[0]}
	var vault string
	for i := 1; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		if name != "--decrypt-vault" {
			out = append(out, args[i])
			continue
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if vault != "" || value == "" || strings.HasPrefix(value, "--") {
			return nil, "", false
		}
		vault = value
	}
	return out, vault, true
}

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
