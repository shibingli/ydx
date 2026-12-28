// Package scim adapts the github.com/shibingli/ydx/auth/directory/scim server to the YD router. The
// core package keeps its net/http handler; this package owns the YD router registration so the
// protocol package does not import ydx/router. | Package scim 把
// github.com/shibingli/ydx/auth/directory/scim 服务端适配到 YD 路由。核心包保留 net/http 处理器；本包
// 负责 YD 路由注册，使协议包不再 import ydx/router。
package scim

import (
	"net/http"
	"strings"

	corescim "github.com/shibingli/ydx/auth/directory/scim"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Register mounts the SCIM endpoints on r below prefix. Static .search routes take precedence over
// the :id routes because the router ranks static segments above parameter segments. | Register 把
// SCIM 端点挂载到 r 的 prefix 之下。由于路由器将静态段排在参数段之前，静态 .search 路由优先于 :id
// 路由。
func Register(r *ydxrouter.Router, server *corescim.Server, prefix string) {
	if r == nil || server == nil {
		return
	}
	mount := normalizePrefix(prefix)
	handler := server.HTTPHandler(mount)
	register := func(method, path string) {
		r.Handle(method, mount+path, func(c *ydxrouter.Ctx) { handler.ServeHTTP(c.Writer, c.Request) })
	}
	register(http.MethodGet, "/Users")
	register(http.MethodPost, "/Users")
	register(http.MethodPost, "/Users/.search")
	register(http.MethodGet, "/Users/:id")
	register(http.MethodPut, "/Users/:id")
	register(http.MethodPatch, "/Users/:id")
	register(http.MethodDelete, "/Users/:id")
	register(http.MethodGet, "/Groups")
	register(http.MethodPost, "/Groups")
	register(http.MethodPost, "/Groups/.search")
	register(http.MethodGet, "/Groups/:id")
	register(http.MethodPut, "/Groups/:id")
	register(http.MethodPatch, "/Groups/:id")
	register(http.MethodDelete, "/Groups/:id")
	register(http.MethodGet, "/Me")
	register(http.MethodPut, "/Me")
	register(http.MethodPatch, "/Me")
	register(http.MethodGet, "/ServiceProviderConfig")
	register(http.MethodGet, "/ResourceTypes")
	register(http.MethodGet, "/ResourceTypes/:name")
	register(http.MethodGet, "/Schemas")
	register(http.MethodGet, "/Schemas/:urn")
	register(http.MethodPost, "/Bulk")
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
