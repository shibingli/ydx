// Package kms adapts the github.com/shibingli/ydx/auth/keymgmt/kms HTTP API to the YD router. The
// core package keeps its net/http handler; this package owns the YD router registration so the
// protocol package does not import ydx/router. | Package kms 把
// github.com/shibingli/ydx/auth/keymgmt/kms 的 HTTP API 适配到 YD 路由。核心包保留 net/http 处理器；
// 本包负责 YD 路由注册，使协议包不再 import ydx/router。
package kms

import (
	"net/http"
	"strings"

	corekms "github.com/shibingli/ydx/auth/keymgmt/kms"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Register mounts the KMS routes on r under prefix. Path parameters use the YD router's ":id"
// syntax. | Register 在 prefix 下把 KMS 路由挂载到 r。路径参数使用 YD 路由的 ":id" 语法。
func Register(r *ydxrouter.Router, server *corekms.Server, prefix string) {
	if r == nil || server == nil {
		return
	}
	mount := normalizePrefix(prefix)
	handler := server.HTTPHandler(mount)
	handle := func(method, path string) {
		r.Handle(method, mount+path, func(c *ydxrouter.Ctx) { handler.ServeHTTP(c.Writer, c.Request) })
	}
	handle(http.MethodPost, "/keys")
	handle(http.MethodGet, "/keys")
	handle(http.MethodGet, "/keys/:id")
	handle(http.MethodPatch, "/keys/:id")
	handle(http.MethodDelete, "/keys/:id")
	handle(http.MethodPost, "/keys/:id/activate")
	handle(http.MethodPost, "/keys/:id/deactivate")
	handle(http.MethodPost, "/keys/:id/compromise")
	handle(http.MethodPost, "/keys/:id/destroy")
	handle(http.MethodPost, "/keys/:id/rotate")
	handle(http.MethodGet, "/keys/:id/versions")
	handle(http.MethodPost, "/keys/:id/export")
	handle(http.MethodPost, "/encrypt")
	handle(http.MethodPost, "/decrypt")
	handle(http.MethodPost, "/sign")
	handle(http.MethodPost, "/verify")
	handle(http.MethodPost, "/generate-data-key")
	handle(http.MethodPost, "/random")
	handle(http.MethodGet, "/audit")
	for _, path := range routePaths {
		r.Handle(http.MethodOptions, mount+path, func(c *ydxrouter.Ctx) { server.Preflight(c.Writer, c.Request) })
	}
}

// routePaths lists the route paths that answer OPTIONS preflight requests. | routePaths 列出响应
// OPTIONS 预检请求的路由路径。
var routePaths = []string{
	"/keys",
	"/keys/:id",
	"/keys/:id/activate",
	"/keys/:id/deactivate",
	"/keys/:id/compromise",
	"/keys/:id/destroy",
	"/keys/:id/rotate",
	"/keys/:id/versions",
	"/keys/:id/export",
	"/encrypt",
	"/decrypt",
	"/sign",
	"/verify",
	"/generate-data-key",
	"/random",
	"/audit",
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
