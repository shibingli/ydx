// Package oidc adapts the github.com/shibingli/ydx/auth/protocol/oidc provider to the YD router.
// The core package keeps its net/http handlers; this package owns the YD router registration so the
// protocol package does not import ydx/router. | Package oidc 把
// github.com/shibingli/ydx/auth/protocol/oidc 提供方适配到 YD 路由。核心包保留 net/http 处理器；本包
// 负责 YD 路由注册，使协议包不再 import ydx/router。
package oidc

import (
	"net/http"

	coreoidc "github.com/shibingli/ydx/auth/protocol/oidc"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Register mounts the OpenID Provider endpoints on r. The OAuth endpoints are mounted separately by
// oauth2.Register; mounting both is the normal composition. | Register 把 OpenID 提供方端点挂载到 r。
// OAuth 端点由 oauth2.Register 单独挂载；同时挂载两者是常规组合。
func Register(r *ydxrouter.Router, provider *coreoidc.Provider) {
	if r == nil || provider == nil {
		return
	}
	config := provider.Config()
	r.HandleRaw(http.MethodGet, provider.Path(config.DiscoveryPath), provider.Discovery)
	r.HandleRaw(http.MethodGet, provider.Path(config.JWKSPath), provider.JWKS)
	r.HandleRaw(http.MethodGet, provider.Path(config.UserInfoPath), provider.UserInfo)
	r.HandleRaw(http.MethodPost, provider.Path(config.UserInfoPath), provider.UserInfo)
	if config.EnableLogout {
		r.HandleRaw(http.MethodGet, provider.Path(config.EndSessionPath), provider.EndSession)
		r.HandleRaw(http.MethodPost, provider.Path(config.EndSessionPath), provider.EndSession)
	}
	if config.SessionManagement {
		r.HandleRaw(http.MethodGet, provider.Path(config.CheckSessionPath), provider.CheckSession)
	}
	if config.FrontchannelLogout {
		r.HandleRaw(http.MethodGet, provider.Path(config.FrontchannelLogoutPath), provider.FrontchannelLogout)
	}
	if config.BackchannelLogout {
		r.HandleRaw(http.MethodPost, provider.Path(config.BackchannelLogoutPath), provider.BackchannelLogout)
	}
	if config.EnableRegistration {
		r.HandleRaw(http.MethodPost, provider.Path(config.RegistrationPath), provider.RegisterClient)
		management := provider.Path(config.RegistrationPath) + "/:client_id"
		handler := func(c *ydxrouter.Ctx) { provider.ClientConfiguration(c.Writer, c.Request) }
		r.Handle(http.MethodGet, management, handler)
		r.Handle(http.MethodPut, management, handler)
		r.Handle(http.MethodDelete, management, handler)
	}
}
