package output

import "strings"

// SensitivePolicyVersion identifies the presentation classification policy.
const SensitivePolicyVersion = "1"

// SensitiveField classifies fields whose values should be withheld from
// presentation exports. This is deliberately conservative and does not alter
// the authoritative source used for assessment.
func SensitiveField(name string) bool {
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(name))
	switch name {
	case "password", "passwd", "passphrase", "token", "accesstoken", "refreshtoken",
		"bearertoken", "sessiontoken", "securitytoken", "xamzsecuritytoken",
		"clientsecret", "secret", "privatekey", "secretaccesskey", "awssecretaccesskey",
		"apikey", "accesskeyid", "authorization", "proxyauthorization", "cookie",
		"setcookie", "credentials", "connectionstring", "dsn", "annotations",
		"env", "environmentvariables":
		return true
	}
	return false
}
