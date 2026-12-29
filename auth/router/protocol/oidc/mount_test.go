package oidc

import (
	. "github.com/shibingli/ydx/auth/protocol/oidc"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
	routeroauth2 "github.com/shibingli/ydx/auth/router/protocol/oauth2"
	"github.com/shibingli/ydx/router"
)

// mountOAuthServer mounts the OAuth endpoints used by the OIDC fixture. | mountOAuthServer 挂载 OIDC
// 测试夹具使用的 OAuth 端点。
func mountOAuthServer(r *router.Router, server *oauth2.Server) {
	routeroauth2.Register(r, routeroauth2.NewHandler(server, routeroauth2.Options{}))
}

// mountProvider mounts the OpenID Provider endpoints used by the OIDC fixture. | mountProvider 挂载
// OIDC 测试夹具使用的 OpenID 提供方端点。
func mountProvider(r *router.Router, provider *Provider) {
	Register(r, handlerFor(provider))
}
