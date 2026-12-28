// Package router adapts the ydx auth toolkit to the YD router and to native net/http. It is a
// standalone module so the auth core packages stay transport-neutral: auth, auth/authz/rbac,
// auth/token/jwt and the protocol packages no longer import ydx/router or net/http for their
// domain logic.
//
// # YD router | YD 路由
//
//	r := ydxrouter.New()
//	r.Use(authrouter.Middleware(svc.Sessions(), authrouter.SessionOptions{RequireSession: true}))
//	r.Use(authrouter.RequirePermission("user:read"))
//	r.GET("/me", func(c *ydxrouter.Ctx) {
//		principal, _ := authrouter.PrincipalFromCtx(c)
//		_ = c.JSON(http.StatusOK, principal)
//	})
//
// # net/http | 原生 net/http
//
//	mux := http.NewServeMux()
//	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
//		principal, _ := authrouter.PrincipalFromRequest(r)
//		_ = principal
//	})
//	handler := authrouter.HTTPMiddleware(svc.Sessions(), authrouter.SessionOptions{RequireSession: true})(mux)
//
// # Other routers | 其它路由
//
// A router framework that is not supported here can bind the same transport-neutral seams without
// importing ydx/router: SessionManager.Validate, VerifyCSRF, RotateIfDue and Principal on the auth side, plus auth.ContextWithPrincipal and auth.ContextWithSession for request-scoped values. | 本包未
// 支持的路由框架可以直接绑定同一组与传输无关的接缝而不引入 ydx/router：auth 侧使用
// SessionManager.Validate、VerifyCSRF、RotateIfDue 与 Principal，请求作用域取值使用
// auth.ContextWithPrincipal 与 auth.ContextWithSession。
//
// Package router 将 ydx 认证工具集适配到 YD 路由与原生 net/http。它是独立模块，使 auth 核心包保持
// 传输无关。核心会话、访问控制、RBAC 与 JWT 适配已经迁入本模块；各协议包的 HTTP 服务器迁移进度见
// README 的“迁移状态”。
package router
