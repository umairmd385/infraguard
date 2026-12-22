package engine

import (
	"errors"
	"fmt"
	"testing"

	"github.com/umairmd385/infraguard/internal/netguard"
)

func TestErrorReasonsNameTheFailureWithoutRemoteText(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{netguard.ErrDNS, "dns_failed"},
		{netguard.ErrQueryBudget, "dns_query_budget_spent"},
		{netguard.ErrConnect, "connect_failed"},
		{netguard.ErrTLS, "tls_handshake_failed"},
		{netguard.ErrUntrusted, "certificate_untrusted"},
		{netguard.ErrHTTP, "http_no_response"},
		{netguard.ErrBlocked, "destination_blocked"},
		{netguard.ErrTargetBudget, "target_budget_spent"},
		{errors.Join(netguard.ErrHTTP, errors.New("remote says secret=1")), "http_no_response"},
		{fmt.Errorf("remote says %s", "anything"), "failed"},
	} {
		if got := errorReason(tc.err); got != tc.want {
			t.Errorf("errorReason(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}
