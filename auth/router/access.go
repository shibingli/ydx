package router

import (
	"net/http"

	"github.com/shibingli/ydx/auth"
	ydxrouter "github.com/shibingli/ydx/router"
)

// AccessOptions configures RequireAccess. | AccessOptions 配置 RequireAccess。
type AccessOptions struct {
	// Permissions are checked against Principal.Permissions. | Permissions 对 Principal.Permissions 检查。
	Permissions []string
	// Roles are checked against Principal.Roles. | Roles 对 Principal.Roles 检查。
	Roles []string
	// Scopes are checked against Principal.Scopes. | Scopes 对 Principal.Scopes 检查。
	Scopes []string
	// Any requires any listed item instead of all of them. | Any 要求任一列出的项，而不是全部。
	Any bool
	// ErrorHandler renders failures for the YD router; the HTTP variants ignore it. | ErrorHandler
	// 为 YD 路由渲染失败响应；HTTP 变体忽略该字段。
	ErrorHandler func(c *ydxrouter.Ctx, err error)
}

// RequireAccess returns the YD router middleware that enforces access requirements. | RequireAccess
// 返回强制执行访问要求的 YD 路由中间件。
//
// The principal is read from the request context written by Middleware or by another adapter that
// calls auth.ContextWithPrincipal. An absent principal is rejected with 401; a principal lacking the
// requirement is rejected with 403. | 主体取自 Middleware 或调用 auth.ContextWithPrincipal 的其它
// 适配器写入的请求上下文。缺少主体时以 401 拒绝；主体不满足要求时以 403 拒绝。
func RequireAccess(opts AccessOptions) ydxrouter.Middleware {
	return func(c *ydxrouter.Ctx) {
		if c == nil || c.Request == nil {
			failRouter(c, opts.ErrorHandler, http.StatusUnauthorized, auth.ErrUnauthorized)
			return
		}
		principal, ok := PrincipalFromRequest(c.Request)
		if !ok || principal == nil {
			failRouter(c, opts.ErrorHandler, http.StatusUnauthorized, auth.ErrUnauthorized)
			return
		}
		if !principalSatisfies(principal, opts) {
			failRouter(c, opts.ErrorHandler, http.StatusForbidden, auth.ErrForbidden)
			return
		}
		c.Next()
	}
}

// RequireAccessHTTP returns the standard net/http equivalent of RequireAccess. | RequireAccessHTTP
// 返回与 RequireAccess 等价的标准 net/http 中间件。
func RequireAccessHTTP(opts AccessOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := PrincipalFromRequest(r)
			if !ok || principal == nil {
				writeHTTPError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if !principalSatisfies(principal, opts) {
				writeHTTPError(w, http.StatusForbidden, "forbidden")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequirePermission returns the YD router middleware enforcing one permission. | RequirePermission
// 返回强制单个权限的 YD 路由中间件。
func RequirePermission(permission string) ydxrouter.Middleware {
	return RequireAccess(AccessOptions{Permissions: []string{permission}})
}

// RequirePermissionHTTP returns the net/http equivalent of RequirePermission. | RequirePermissionHTTP
// 返回 RequirePermission 的 net/http 等价物。
func RequirePermissionHTTP(permission string) func(http.Handler) http.Handler {
	return RequireAccessHTTP(AccessOptions{Permissions: []string{permission}})
}

// principalSatisfies applies the access requirements. | principalSatisfies 应用访问要求。
func principalSatisfies(p *auth.Principal, opts AccessOptions) bool {
	checks := make([]bool, 0, len(opts.Permissions)+len(opts.Roles)+len(opts.Scopes))
	for _, permission := range opts.Permissions {
		checks = append(checks, p.HasPermission(permission))
	}
	for _, role := range opts.Roles {
		checks = append(checks, p.HasRole(role))
	}
	for _, scope := range opts.Scopes {
		checks = append(checks, p.HasScope(scope))
	}
	if len(checks) == 0 {
		return true
	}
	if opts.Any {
		for _, ok := range checks {
			if ok {
				return true
			}
		}
		return false
	}
	for _, ok := range checks {
		if !ok {
			return false
		}
	}
	return true
}
