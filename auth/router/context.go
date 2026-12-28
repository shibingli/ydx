package router

import (
	"github.com/shibingli/ydx/auth"
	ydxrouter "github.com/shibingli/ydx/router"
)

// PrincipalFromCtx returns the principal stored in the request context by Middleware or by another
// adapter that calls auth.ContextWithPrincipal. | PrincipalFromCtx 返回 Middleware 或调用
// auth.ContextWithPrincipal 的其它适配器存入请求上下文的主体。
func PrincipalFromCtx(c *ydxrouter.Ctx) (*auth.Principal, bool) {
	if c == nil || c.Request == nil {
		return nil, false
	}
	return PrincipalFromRequest(c.Request)
}

// SessionFromCtx returns the session stored in the request context by Middleware. | SessionFromCtx
// 返回 Middleware 存入请求上下文的会话。
func SessionFromCtx(c *ydxrouter.Ctx) (*auth.Session, bool) {
	if c == nil || c.Request == nil {
		return nil, false
	}
	return auth.SessionFromContext(c.Request.Context())
}

// CtxPrincipalOrError returns the router principal or auth.ErrUnauthorized. | CtxPrincipalOrError
// 返回路由主体或 auth.ErrUnauthorized。
func CtxPrincipalOrError(c *ydxrouter.Ctx) (*auth.Principal, error) {
	if p, ok := PrincipalFromCtx(c); ok {
		return p, nil
	}
	return nil, auth.ErrUnauthorized
}
