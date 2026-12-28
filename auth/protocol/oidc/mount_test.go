package oidc

import (
	"net/http"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/router"
)

// mountOAuthServer mounts the OAuth endpoints used by the OIDC fixture. | mountOAuthServer 挂载 OIDC
// 测试夹具使用的 OAuth 端点。
func mountOAuthServer(r *router.Router, server *oauth2.Server) {
	config := server.Config()
	r.HandleRaw(http.MethodGet, server.Path(config.AuthorizationPath), server.Authorize)
	r.HandleRaw(http.MethodPost, server.Path(config.AuthorizationPath), server.Authorize)
	r.HandleRaw(http.MethodPost, server.Path(config.TokenPath), server.Token)
	r.HandleRaw(http.MethodPost, server.Path(config.IntrospectionPath), server.Introspect)
	r.HandleRaw(http.MethodPost, server.Path(config.RevocationPath), server.Revoke)
	r.HandleRaw(http.MethodGet, server.Path(config.MetadataPath), server.Metadata)
	if !config.DisableDeviceFlow {
		r.HandleRaw(http.MethodPost, server.Path(config.DeviceAuthorizationPath), server.DeviceAuthorization)
		r.HandleRaw(http.MethodGet, server.Path(config.DeviceVerificationPath), server.DeviceVerification)
		r.HandleRaw(http.MethodPost, server.Path(config.DeviceVerificationPath), server.DeviceVerification)
	}
	r.HandleRaw(http.MethodPost, server.Path(config.PARPath), server.PAR)
}

// mountProvider mounts the OpenID Provider endpoints used by the OIDC fixture. | mountProvider 挂载
// OIDC 测试夹具使用的 OpenID 提供方端点。
func mountProvider(r *router.Router, provider *Provider) {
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
		handler := func(c *router.Ctx) { provider.ClientConfiguration(c.Writer, c.Request) }
		r.Handle(http.MethodGet, management, handler)
		r.Handle(http.MethodPut, management, handler)
		r.Handle(http.MethodDelete, management, handler)
	}
}
