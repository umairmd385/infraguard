package netguard

import (
	"net/http"
	"testing"
)

// AWSTestGuard is a guard for one granted account whose AWS hosts are served by
// handler on loopback, for tests outside this package.
func AWSTestGuard(t *testing.T, handler http.HandlerFunc) *Guard { return newAWSFixture(t, handler).g }
