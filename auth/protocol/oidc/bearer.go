package oidc

import (
	"net/http"
	"strings"

	"github.com/shibingli/ydx/auth"
)

// bearerToken extracts an RFC 6750 bearer token from the Authorization header. | bearerToken 从
// Authorization 头提取 RFC 6750 承载令牌。
func bearerToken(r *http.Request) (string, error) {
	if r == nil {
		return "", auth.ErrUnauthorized
	}
	header := r.Header.Get("Authorization")
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", auth.ErrUnauthorized
	}
	token := strings.TrimSpace(header[7:])
	if token == "" {
		return "", auth.ErrUnauthorized
	}
	return token, nil
}

// validateSessionRequest validates the session cookie of r. | validateSessionRequest 校验 r 的会话 Cookie。
func validateSessionRequest(manager *auth.SessionManager, r *http.Request) (*auth.Session, error) {
	if r == nil {
		return nil, auth.ErrSessionNotFound
	}
	cookie, err := r.Cookie(manager.Config().CookieName)
	if err != nil || cookie.Value == "" {
		return nil, auth.ErrSessionNotFound
	}
	return manager.Validate(r.Context(), cookie.Value)
}
