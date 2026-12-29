package federation

import (
	"errors"
	"net/http"
	"testing"

	"github.com/shibingli/ydx/auth"
	corefederation "github.com/shibingli/ydx/auth/protocol/federation"
)

// TestFailureStatusMappings verifies HTTP status mapping for federated login failures. |
// TestFailureStatusMappings 校验联合登录失败的 HTTP 状态映射。
func TestFailureStatusMappings(t *testing.T) {
	cases := []struct {
		err    error
		status int
	}{
		{corefederation.ErrProviderDenied, http.StatusUnauthorized},
		{corefederation.ErrStateExpired, http.StatusBadRequest},
		{corefederation.ErrStateMismatch, http.StatusBadRequest},
		{corefederation.ErrMissingCode, http.StatusBadRequest},
		{corefederation.ErrNonceMismatch, http.StatusBadRequest},
		{corefederation.ErrTokenExchange, http.StatusBadGateway},
		{corefederation.ErrUserInfo, http.StatusBadGateway},
		{corefederation.ErrAccountLinkConflict, http.StatusConflict},
		{corefederation.ErrProviderNotFound, http.StatusNotFound},
		{auth.ErrAccountDisabled, http.StatusForbidden},
		{auth.ErrAccountLocked, http.StatusForbidden},
		{auth.ErrAccountPending, http.StatusForbidden},
		{corefederation.ErrProviderConfig, http.StatusInternalServerError},
		{corefederation.ErrInvalidRequest, http.StatusBadRequest},
		{corefederation.ErrTransport, http.StatusBadGateway},
		{errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		if got := failureStatus(tc.err); got != tc.status {
			t.Errorf("failureStatus(%v) = %d，期望 %d", tc.err, got, tc.status)
		}
	}
}
