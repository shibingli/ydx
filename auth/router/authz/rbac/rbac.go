// Package rbac adapts the github.com/shibingli/ydx/auth/authz/rbac policy engine to the YD router
// and to native net/http. The core package keeps roles, policies, conditions, snapshots and the
// authorization engine transport-neutral; this package reads the authenticated principal from the
// request context and renders authorization failures. | Package rbac 把
// github.com/shibingli/ydx/auth/authz/rbac 策略引擎适配到 YD 路由与原生 net/http。核心包只保留角色、
// 策略、条件、快照与授权引擎等传输无关逻辑；本包从请求上下文读取已认证主体并渲染授权失败。
//
// # YD router | YD 路由
//
// Require, RequireAny and RequireAll return ydxrouter.Middleware. Denials abort the remaining chain
// explicitly because the YD router keeps dispatching after a middleware returns. | Require、
// RequireAny 与 RequireAll 返回 ydxrouter.Middleware。拒绝会显式中止后续调用链，因为 YD 路由在中间件
// 返回后仍会继续调度。
//
// # net/http | 原生 net/http
//
// RequireHTTP, RequireAnyHTTP and RequireAllHTTP return standard net/http middleware. | RequireHTTP、
// RequireAnyHTTP 与 RequireAllHTTP 返回标准 net/http 中间件。
//
// # Failures | 失败处理
//
// A missing principal yields 401, a denied decision yields 403 and an unexpected engine error
// yields 500. WithErrorHandler and WithHTTPErrorHandler replace the default JSON renderers.
// | 缺少主体返回 401，拒绝决策返回 403，引擎意外错误返回 500。WithErrorHandler 与
// WithHTTPErrorHandler 可替换默认 JSON 渲染器。
//
// # Example | 示例
//
// In the example below corerbac is github.com/shibingli/ydx/auth/authz/rbac, ydxrouter is
// github.com/shibingli/ydx/router and authrouter is github.com/shibingli/ydx/auth/router. | 下例中
// corerbac 是 github.com/shibingli/ydx/auth/authz/rbac，ydxrouter 是
// github.com/shibingli/ydx/router，authrouter 是 github.com/shibingli/ydx/auth/router。
//
//	engine := corerbac.New()
//	_ = engine.AddRole(ctx, corerbac.Role{Name: "viewer", Permissions: []string{"post:read"}})
//
//	// YD router | YD 路由
//	r := ydxrouter.New()
//	r.GET("/posts", postsHandler, rbac.Require(engine, "post:read", nil))
//
//	// Native net/http | 原生 net/http
//	mux := http.NewServeMux()
//	mux.Handle("/posts", rbac.RequireHTTP(engine, "post:read", nil)(postsHTTPHandler))
//
// Both adapters require an earlier authentication middleware, such as authrouter.Middleware, to
// attach the principal. | 两种适配器都需要更早的认证中间件（例如 authrouter.Middleware）附加主体。
package rbac

import (
	"net/http"
	"strings"

	"github.com/shibingli/ydx/auth"
	corerbac "github.com/shibingli/ydx/auth/authz/rbac"
	authrouter "github.com/shibingli/ydx/auth/router"
	ydxrouter "github.com/shibingli/ydx/router"
)

// ErrorHandler renders an authorization failure for the YD router. | ErrorHandler 为 YD 路由渲染授权失败。
type ErrorHandler func(c *ydxrouter.Ctx, err error)

// HTTPErrorHandler renders an authorization failure for net/http. | HTTPErrorHandler 为 net/http 渲染授权失败。
type HTTPErrorHandler func(w http.ResponseWriter, r *http.Request, err error)

// MiddlewareOption configures the authorization middlewares. | MiddlewareOption 配置授权中间件。
type MiddlewareOption func(*middlewareConfig)

// WithErrorHandler installs a custom YD router failure renderer. | WithErrorHandler 安装自定义 YD 路由失败渲染器。
func WithErrorHandler(handler ErrorHandler) MiddlewareOption {
	return func(config *middlewareConfig) {
		if handler != nil {
			config.errorHandler = handler
		}
	}
}

// WithHTTPErrorHandler installs a custom net/http failure renderer. | WithHTTPErrorHandler 安装自定义 net/http 失败渲染器。
func WithHTTPErrorHandler(handler HTTPErrorHandler) MiddlewareOption {
	return func(config *middlewareConfig) {
		if handler != nil {
			config.httpErrorHandler = handler
		}
	}
}

// Require returns a native YD router middleware enforcing one permission. | Require 返回强制单个权限的原生 YD 路由中间件。
//
// The principal is read with authrouter.PrincipalFromRequest. A missing principal yields 401 and a
// denied decision yields 403; unexpected errors yield 500. The resource callback may be nil. | 主体经
// authrouter.PrincipalFromRequest 读取。缺少主体返回 401，拒绝决策返回 403，意外错误返回 500。resource
// 回调可以为空。
func Require(engine *corerbac.Engine, permission string, resource func(*ydxrouter.Ctx) string, opts ...MiddlewareOption) ydxrouter.Middleware {
	config := newMiddlewareConfig(opts)
	if engine == nil {
		return func(c *ydxrouter.Ctx) { config.routerDenied(c, corerbac.ErrNilEngine) }
	}
	return func(c *ydxrouter.Ctx) {
		if c == nil {
			return
		}
		principal, ok := authrouter.PrincipalFromRequest(c.Request)
		if !ok || principal == nil {
			config.routerDenied(c, auth.ErrUnauthorized)
			return
		}
		var target string
		if resource != nil {
			target = resource(c)
		}
		requestCtx := requestContext(c)
		decision, err := authorizeRequest(requestCtx, engine, principal, permission, target, environmentForRequest(c.Request))
		if err != nil {
			config.routerDenied(c, err)
			return
		}
		if !decision.Allowed {
			config.routerDenied(c, forbiddenError(permission, decision))
			return
		}
		c.Next()
	}
}

// RequireAny returns a YD router middleware accepting any one of permissions. | RequireAny 返回接受
// permissions 中任意一个的 YD 路由中间件。
func RequireAny(engine *corerbac.Engine, permissions []string, resource func(*ydxrouter.Ctx) string, opts ...MiddlewareOption) ydxrouter.Middleware {
	config := newMiddlewareConfig(opts)
	if engine == nil {
		return func(c *ydxrouter.Ctx) { config.routerDenied(c, corerbac.ErrNilEngine) }
	}
	return func(c *ydxrouter.Ctx) {
		if c == nil {
			return
		}
		principal, ok := authrouter.PrincipalFromRequest(c.Request)
		if !ok || principal == nil {
			config.routerDenied(c, auth.ErrUnauthorized)
			return
		}
		var target string
		if resource != nil {
			target = resource(c)
		}
		requestCtx := requestContext(c)
		decision, err := authorizeAny(requestCtx, engine, principal, permissions, target, environmentForRequest(c.Request))
		if err != nil {
			config.routerDenied(c, err)
			return
		}
		if !decision.Allowed {
			config.routerDenied(c, forbiddenError(strings.Join(permissions, ","), decision))
			return
		}
		c.Next()
	}
}

// RequireAll returns a YD router middleware requiring every permission. | RequireAll 返回要求全部权限的 YD 路由中间件。
func RequireAll(engine *corerbac.Engine, permissions []string, resource func(*ydxrouter.Ctx) string, opts ...MiddlewareOption) ydxrouter.Middleware {
	config := newMiddlewareConfig(opts)
	if engine == nil {
		return func(c *ydxrouter.Ctx) { config.routerDenied(c, corerbac.ErrNilEngine) }
	}
	return func(c *ydxrouter.Ctx) {
		if c == nil {
			return
		}
		principal, ok := authrouter.PrincipalFromRequest(c.Request)
		if !ok || principal == nil {
			config.routerDenied(c, auth.ErrUnauthorized)
			return
		}
		var target string
		if resource != nil {
			target = resource(c)
		}
		requestCtx := requestContext(c)
		decision, err := authorizeAll(requestCtx, engine, principal, permissions, target, environmentForRequest(c.Request))
		if err != nil {
			config.routerDenied(c, err)
			return
		}
		if !decision.Allowed {
			config.routerDenied(c, forbiddenError(strings.Join(permissions, ","), decision))
			return
		}
		c.Next()
	}
}

// RequireHTTP returns the standard net/http equivalent of Require. | RequireHTTP 返回 Require 的标准 net/http 等价物。
//
// The principal is read with authrouter.PrincipalFromRequest. A missing principal yields 401 and a
// denied decision yields 403; unexpected errors yield 500. The resource callback may be nil. | 主体经
// authrouter.PrincipalFromRequest 读取。缺少主体返回 401，拒绝决策返回 403，意外错误返回 500。resource
// 回调可以为空。
func RequireHTTP(engine *corerbac.Engine, permission string, resource func(*http.Request) string, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	config := newMiddlewareConfig(opts)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if engine == nil {
				config.httpFailure(w, r, corerbac.ErrNilEngine)
				return
			}
			principal, ok := authrouter.PrincipalFromRequest(r)
			if !ok || principal == nil {
				config.httpFailure(w, r, auth.ErrUnauthorized)
				return
			}
			var target string
			if resource != nil {
				target = resource(r)
			}
			decision, err := authorizeRequest(r.Context(), engine, principal, permission, target, environmentForRequest(r))
			if err != nil {
				config.httpFailure(w, r, err)
				return
			}
			if !decision.Allowed {
				config.httpFailure(w, r, forbiddenError(permission, decision))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAnyHTTP returns the standard net/http equivalent of RequireAny. | RequireAnyHTTP 返回 RequireAny 的标准 net/http 等价物。
func RequireAnyHTTP(engine *corerbac.Engine, permissions []string, resource func(*http.Request) string, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	config := newMiddlewareConfig(opts)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if engine == nil {
				config.httpFailure(w, r, corerbac.ErrNilEngine)
				return
			}
			principal, ok := authrouter.PrincipalFromRequest(r)
			if !ok || principal == nil {
				config.httpFailure(w, r, auth.ErrUnauthorized)
				return
			}
			var target string
			if resource != nil {
				target = resource(r)
			}
			decision, err := authorizeAny(r.Context(), engine, principal, permissions, target, environmentForRequest(r))
			if err != nil {
				config.httpFailure(w, r, err)
				return
			}
			if !decision.Allowed {
				config.httpFailure(w, r, forbiddenError(strings.Join(permissions, ","), decision))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAllHTTP returns the standard net/http equivalent of RequireAll. | RequireAllHTTP 返回 RequireAll 的标准 net/http 等价物。
func RequireAllHTTP(engine *corerbac.Engine, permissions []string, resource func(*http.Request) string, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	config := newMiddlewareConfig(opts)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if engine == nil {
				config.httpFailure(w, r, corerbac.ErrNilEngine)
				return
			}
			principal, ok := authrouter.PrincipalFromRequest(r)
			if !ok || principal == nil {
				config.httpFailure(w, r, auth.ErrUnauthorized)
				return
			}
			var target string
			if resource != nil {
				target = resource(r)
			}
			decision, err := authorizeAll(r.Context(), engine, principal, permissions, target, environmentForRequest(r))
			if err != nil {
				config.httpFailure(w, r, err)
				return
			}
			if !decision.Allowed {
				config.httpFailure(w, r, forbiddenError(strings.Join(permissions, ","), decision))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
