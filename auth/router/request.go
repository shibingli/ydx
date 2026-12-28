package router

import (
	"net/http"
	"strings"

	"github.com/shibingli/ydx/auth"
)

// PrincipalFromRequest returns the principal attached to r by Middleware or by another adapter that
// calls auth.ContextWithPrincipal. | PrincipalFromRequest 返回 Middleware 或调用
// auth.ContextWithPrincipal 的其它适配器附加到 r 的主体。
func PrincipalFromRequest(r *http.Request) (*auth.Principal, bool) {
	if r == nil {
		return nil, false
	}
	return auth.PrincipalFromContext(r.Context())
}

// PrincipalOrError returns the request principal or auth.ErrUnauthorized. | PrincipalOrError 返回请求
// 主体或 auth.ErrUnauthorized。
func PrincipalOrError(r *http.Request) (*auth.Principal, error) {
	if p, ok := PrincipalFromRequest(r); ok {
		return p, nil
	}
	return nil, auth.ErrUnauthorized
}

// BearerToken extracts an RFC 6750 bearer token from the Authorization header. | BearerToken 从
// Authorization 头提取 RFC 6750 承载令牌。
//
// The scheme match is case-insensitive and the scheme must be followed by one space; leading and
// trailing whitespace around the token is removed. An empty token returns auth.ErrUnauthorized. | 方案
// 匹配不区分大小写且方案后必须有一个空格；令牌前后的空白会被移除。令牌为空时返回 auth.ErrUnauthorized。
func BearerToken(r *http.Request) (string, error) {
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
