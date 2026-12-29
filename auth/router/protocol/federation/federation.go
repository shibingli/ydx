// Package federation adapts the github.com/shibingli/ydx/auth/protocol/federation broker to the YD
// router. The core package keeps the provider, state and account logic; this package owns the
// net/http handlers, redirects, cookies and the outbound net/http provider transport. | Package
// federation 把 github.com/shibingli/ydx/auth/protocol/federation 代理适配到 YD 路由。核心包保留
// 提供方、state 与账号逻辑；本包负责 net/http 处理器、重定向、Cookie 与 net/http 提供方出站传输。
package federation

import (
	ydxrouter "github.com/shibingli/ydx/router"
)

// Register mounts {prefix}/:provider/login and {prefix}/:provider/callback on r. Both GET and POST
// callbacks are registered for providers such as Apple that use response_mode=form_post. | Register
// 在 r 上挂载 {prefix}/:provider/login 与 {prefix}/:provider/callback。为 Apple 等使用
// response_mode=form_post 的提供方同时注册 GET 与 POST 回调。
func Register(r *ydxrouter.Router, broker *Broker, prefix string) {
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
