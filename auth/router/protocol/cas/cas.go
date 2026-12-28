// Package cas adapts the github.com/shibingli/ydx/auth/protocol/cas server to the YD router. The
// core cas package keeps its net/http handlers; this package owns the YD router registration and
// middleware so the protocol package does not import ydx/router. | Package cas 把
// github.com/shibingli/ydx/auth/protocol/cas 服务端适配到 YD 路由。核心 cas 包保留 net/http 处理器；
// 本包负责 YD 路由注册与中间件，使协议包不再 import ydx/router。
package cas

import (
	"net/http"
	"strings"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Register mounts every CAS protocol endpoint on r under prefix. The prefix may be empty, "cas" or
// "/cas"; it is normalized to "" or "/cas". | Register 在 prefix 下把全部 CAS 协议端点挂载到 r。
// prefix 可以为空、"cas" 或 "/cas"，会被规范化为 "" 或 "/cas"。
func Register(r *ydxrouter.Router, server *corecas.Server, prefix string) {
	if r == nil || server == nil {
		return
	}
	p := normalizePrefix(prefix)
	r.HandleRaw(http.MethodGet, p+"/login", server.Login)
	r.HandleRaw(http.MethodPost, p+"/login", server.Login)
	r.HandleRaw(http.MethodGet, p+"/logout", server.Logout)
	r.HandleRaw(http.MethodPost, p+"/logout", server.Logout)
	r.HandleRaw(http.MethodGet, p+"/serviceValidate", server.ServiceValidate)
	r.HandleRaw(http.MethodGet, p+"/p3/serviceValidate", server.P3ServiceValidate)
	r.HandleRaw(http.MethodGet, p+"/proxyValidate", server.ProxyValidate)
	r.HandleRaw(http.MethodGet, p+"/p3/proxyValidate", server.P3ProxyValidate)
	r.HandleRaw(http.MethodGet, p+"/proxy", server.Proxy)
	r.HandleRaw(http.MethodGet, p+"/validate", server.Validate)
	r.HandleRaw(http.MethodGet, p+"/samlValidate", server.SAMLValidate)
	r.HandleRaw(http.MethodPost, p+"/samlValidate", server.SAMLValidate)
}

// Middleware returns the YD router middleware that reads the TGC cookie and exposes the principal
// through the request context. It reuses the net/http middleware from the core package so both
// entries share one request path. | Middleware 返回读取 TGC Cookie 并经请求上下文暴露主体的 YD 路由
// 中间件。它复用核心包的 net/http 中间件，使两个入口共享同一条请求路径。
func Middleware(server *corecas.Server, options corecas.MiddlewareOptions) ydxrouter.Middleware {
	if server == nil {
		return func(c *ydxrouter.Ctx) {
			fail(c, http.StatusInternalServerError)
		}
	}
	handler := server.HTTPMiddleware(options)
	return func(c *ydxrouter.Ctx) {
		if c == nil || c.Request == nil {
			return
		}
		advanced := false
		next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			advanced = true
			c.Request = r
			c.Next()
		})
		handler(next).ServeHTTP(c.Writer, c.Request)
		if !advanced {
			// The YD router keeps dispatching after a middleware returns without Next, so a
			// rejected request must abort explicitly. | YD 路由在中间件不调用 Next 直接返回后仍会
			// 继续调度，因此被拒绝的请求必须显式终止。
			c.Abort()
		}
	}
}

// fail aborts the YD router chain and answers status. | fail 终止 YD 路由调用链并以 status 应答。
func fail(c *ydxrouter.Ctx, status int) {
	if c == nil {
		return
	}
	c.Abort()
	_ = c.JSON(status, map[string]string{"error": http.StatusText(status)})
}

// normalizePrefix normalizes a mount prefix. | normalizePrefix 规范化挂载前缀。
func normalizePrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix == "/" {
		return ""
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	return strings.TrimRight(prefix, "/")
}
