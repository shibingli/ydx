// Package router adapts a WAF instance to the YD router and to native net/http
// without making the core waf package depend on either routing layer.
//
// The core waf package exposes WAF.Guard as the stable lifecycle seam. This
// subpackage owns the router-specific response-writer hand-off and abort
// behavior, and the net/http wrapper, so applications that do not use a router
// do not compile or link router integration code.
//
// Package router 将 WAF 实例适配到 YD 路由与原生 net/http，同时使 waf 核心包不依赖
// 任何路由层。
//
// waf 核心包以 WAF.Guard 作为稳定的生命周期接缝。本子包负责路由专用的响应写入器
// 交接与中止语义，以及 net/http 包装器，使不使用路由的应用无需编译或链接路由集成代码。
package router

import (
	"net/http"

	ydxrouter "github.com/shibingli/ydx/router"
	"github.com/shibingli/ydx/waf"
)

// Middleware returns the YD router entry point. Register it before middleware
// whose output must also be inspected. A nil engine answers 503 and never calls
// the next handler. | Middleware 返回 YD 路由入口。请把需要检测其输出的中间件注册
// 在它之后。engine 为空时返回 503，绝不调用后续处理器。
func Middleware(engine *waf.WAF) ydxrouter.Middleware {
	return func(c *ydxrouter.Ctx) {
		if engine == nil {
			http.Error(c.Writer, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			c.Abort()
			return
		}
		if !engine.Guard(c.Writer, c.Request, func(writer http.ResponseWriter) {
			original := c.Writer
			c.Writer = writer
			defer func() { c.Writer = original }()
			c.Next()
		}) {
			c.Abort()
		}
	}
}

// HTTPMiddleware returns the native net/http entry point. A nil engine answers
// 503; a nil next behaves as http.NotFoundHandler.
// HTTPMiddleware 返回原生 net/http 入口。engine 为空时返回 503；next 为空时按
// http.NotFoundHandler 处理。
func HTTPMiddleware(engine *waf.WAF, next http.Handler) http.Handler {
	if engine == nil {
		return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		})
	}
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		engine.Guard(rw, r, func(writer http.ResponseWriter) {
			next.ServeHTTP(writer, r)
		})
	})
}
