package netguard

// Signing is deliberately limited to the AWS SDK's signing package. No SDK
// configuration, credential provider, endpoint resolver or HTTP client is used.
import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"golang.org/x/net/http/httpguts"
)

var errSigning = errors.New("aws signing refused")

func signAWS(req *http.Request, body []byte, keyID, secret, session, region, service string, now time.Time) error {
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host == "" ||
		req.URL.User != nil || req.URL.Fragment != "" || req.Host != "" && req.Host != req.URL.Host ||
		keyID == "" || secret == "" || region == "" || service == "" || now.IsZero() ||
		strings.ContainsAny(keyID+secret+session+region+service, "\r\n\x00") ||
		!httpguts.ValidHeaderFieldValue(session) || strings.ContainsAny(session, " \t") ||
		req.Header.Get("Authorization") != "" || req.Header.Get("X-Amz-Security-Token") != "" {
		return errSigning
	}
	if _, err := url.ParseQuery(req.URL.RawQuery); err != nil {
		return errSigning
	}
	seen := map[string]bool{}
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if !httpguts.ValidHeaderFieldName(name) || seen[lower] || lower == "host" ||
			lower == "authorization" || lower == "x-amz-security-token" || len(values) != 1 ||
			!httpguts.ValidHeaderFieldValue(values[0]) {
			return errSigning
		}
		seen[lower] = true
	}
	creds := aws.Credentials{AccessKeyID: keyID, SecretAccessKey: secret, SessionToken: session}
	if err := v4.NewSigner().SignHTTP(req.Context(), creds, req, hashHex(body), service, region, now); err != nil {
		// Never propagate signing errors, which may contain request material.
		return errSigning
	}
	return nil
}

func hashHex(p []byte) string {
	sum := sha256.Sum256(p)
	return hex.EncodeToString(sum[:])
}
