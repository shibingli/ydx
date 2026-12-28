// Package federation adapts the github.com/shibingli/ydx/auth/protocol/federation broker to the YD
// router. The core package keeps its net/http handlers; this package owns the YD router registration
// so the protocol package does not import ydx/router. | Package federation 把
// github.com/shibingli/ydx/auth/protocol/federation 代理适配到 YD 路由。核心包保留 net/http 处理器；
// 本包负责 YD 路由注册，使协议包不再 import ydx/router。
package federation

import (
	"strings"

	corefederation "github.com/shibingli/ydx/auth/protocol/federation"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Register mounts {prefix}/:provider/login and {prefix}/:provider/callback on r. Both GET and POST
// callbacks are registered for providers such as Apple that use response_mode=form_post. | Register
// 在 r 上挂载 {prefix}/:provider/login 与 {prefix}/:provider/callback。为 Apple 等使用
// response_mode=form_post 的提供方同时注册 GET 与 POST 回调。
func Register(r *ydxrouter.Router, broker *corefederation.Broker, prefix string) {
	if r == nil || broker == nil {
		return
	}
	base := normalizePrefix(prefix)
	login := func(c *ydxrouter.Ctx) {
		broker.LoginHandler(c.Param("provider")).ServeHTTP(c.Writer, c.Request)
	}
	callback := func(c *ydxrouter.Ctx) {
		broker.CallbackHandler(c.Param("provider")).ServeHTTP(c.Writer, c.Request)
	}
	r.GET(base+"/:provider/login", login)
	r.GET(base+"/:provider/callback", callback)
	r.POST(base+"/:provider/callback", callback)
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
