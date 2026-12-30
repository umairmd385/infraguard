// Package clusterbind loads explicitly pinned provider connections: a Kubernetes
// API server with a static bearer token at an IP endpoint, or an AWS account with
// static or session keys and approved regions.
package clusterbind

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/umairmd385/infraguard/internal/safefile"
)

const maxBinding = 128 << 10

// Binding is an immutable value once loaded. Never log Token or serialize it.
type Binding struct {
	Endpoint                         netip.AddrPort
	ServerName, ClusterUID, Username string
	CAPEM, Token                     string
}

type document struct {
	Version     int    `json:"version"`
	Endpoint    string `json:"endpoint"`
	ServerName  string `json:"server_name"`
	CAPEM       string `json:"ca_pem"`
	ClusterUID  string `json:"cluster_uid"`
	Username    string `json:"username"`
	TokenFile   string `json:"token_file"`
	TokenSHA256 string `json:"token_sha256"`
}

var dnsName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)

func hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Load verifies the grant's digest before reading the private token. It returns
// the token path and digests so the authorization watcher can recheck both files.
func Load(path, expected string) (Binding, string, string, error) {
	return load(path, expected, safefile.Read, safefile.ReadSecret)
}

func load(path, expected string, read, readSecret func(string, int64) ([]byte, error)) (Binding, string, string, error) {
	var zero Binding
	raw, err := read(path, maxBinding)
	if err != nil || len(expected) != 64 || hash(raw) != expected {
		return zero, "", "", errors.New("connection binding is unreadable or does not match grant")
	}
	var doc document
	if err := strict(raw, &doc, "version", "endpoint", "server_name", "ca_pem", "cluster_uid", "username", "token_file", "token_sha256"); err != nil {
		return zero, "", "", err
	}
	endpoint, err := netip.ParseAddrPort(doc.Endpoint)
	if err != nil || !(endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().IsLoopback() || endpoint.Addr().IsLinkLocalUnicast()) || endpoint.Addr().Zone() != "" || endpoint.Port() == 0 {
		return zero, "", "", errors.New("connection requires a literal unicast IP and port")
	}
	if doc.Version != 1 || len(doc.ServerName) > 253 || !dnsName.MatchString(doc.ServerName) ||
		doc.ClusterUID == "" || len(doc.ClusterUID) > 128 || doc.Username == "" || len(doc.Username) > 256 ||
		strings.ContainsAny(doc.ClusterUID+doc.Username, "\r\n\x00") {
		return zero, "", "", errors.New("invalid connection identity")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(doc.CAPEM)) {
		return zero, "", "", errors.New("invalid connection CA")
	}
	if doc.TokenFile == "" || filepath.Base(doc.TokenFile) != doc.TokenFile || doc.TokenFile == "." || doc.TokenFile == ".." {
		return zero, "", "", errors.New("token_file must be a file name beside the binding")
	}
	base := path[:strings.LastIndex(path, "/")+1]
	tokenPath, err := safefile.Absolute(base + doc.TokenFile)
	if err != nil {
		return zero, "", "", errors.New("invalid token path")
	}
	token, err := readSecret(tokenPath, 64<<10)
	if err != nil || hash(token) != doc.TokenSHA256 {
		return zero, "", "", errors.New("token is unreadable or does not match binding")
	}
	value := strings.TrimSpace(string(token))
	if value == "" || strings.ContainsAny(value, " \t\r\n\x00") {
		return zero, "", "", errors.New("invalid bearer token")
	}
	return Binding{Endpoint: endpoint, ServerName: doc.ServerName, ClusterUID: doc.ClusterUID, Username: doc.Username, CAPEM: doc.CAPEM, Token: value}, tokenPath, hash(token), nil
}

// strict decodes one JSON object holding only the named keys, each at most once:
// encoding/json otherwise accepts duplicate and case-insensitive keys.
func strict(raw []byte, into any, allowed ...string) error {
	keys := json.NewDecoder(bytes.NewReader(raw))
	first, err := keys.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("invalid connection binding")
	}
	seen := map[string]bool{}
	for keys.More() {
		tok, err := keys.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] || !slices.Contains(allowed, key) {
			return errors.New("invalid connection field")
		}
		seen[key] = true
		var value json.RawMessage
		if keys.Decode(&value) != nil {
			return errors.New("invalid connection field")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return errors.New("invalid connection binding")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing connection data")
	}
	return nil
}
