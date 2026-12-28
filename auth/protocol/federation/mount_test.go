package federation

import (
	"net/http"

	"github.com/shibingli/ydx/router"
)

// mountBroker mounts the broker routes on r for tests. | mountBroker 在测试中把代理路由挂载到 r。
func mountBroker(r *router.Router, broker *Broker, prefix string) {
	if r == nil || broker == nil {
		return
	}
	base := normalizePrefix(prefix)
	login := func(c *router.Ctx) {
		broker.LoginHandler(c.Param("provider")).ServeHTTP(c.Writer, c.Request)
	}
	callback := func(c *router.Ctx) {
		broker.CallbackHandler(c.Param("provider")).ServeHTTP(c.Writer, c.Request)
	}
	r.Handle(http.MethodGet, base+"/:provider/login", login)
	r.Handle(http.MethodGet, base+"/:provider/callback", callback)
	r.Handle(http.MethodPost, base+"/:provider/callback", callback)
}
