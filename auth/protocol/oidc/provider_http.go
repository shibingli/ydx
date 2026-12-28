package oidc

import (
	"net/http"
)

// HTTPHandler returns a complete net/http handler for every OpenID Provider endpoint. | HTTPHandler
// 返回包含全部 OpenID 提供方端点的 net/http 处理器。
func (p *Provider) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(p.Path(p.config.DiscoveryPath), p.Discovery)
	mux.HandleFunc(p.Path(p.config.JWKSPath), p.JWKS)
	mux.HandleFunc(p.Path(p.config.UserInfoPath), p.UserInfo)
	if p.config.EnableLogout {
		mux.HandleFunc(p.Path(p.config.EndSessionPath), p.EndSession)
	}
	if p.config.SessionManagement {
		mux.HandleFunc(p.Path(p.config.CheckSessionPath), p.CheckSession)
	}
	if p.config.FrontchannelLogout {
		mux.HandleFunc(p.Path(p.config.FrontchannelLogoutPath), p.FrontchannelLogout)
	}
	if p.config.BackchannelLogout {
		mux.HandleFunc(p.Path(p.config.BackchannelLogoutPath), p.BackchannelLogout)
	}
	if p.config.EnableRegistration {
		mux.HandleFunc(p.Path(p.config.RegistrationPath), p.RegisterClient)
		prefix := p.Path(p.config.RegistrationPath) + "/"
		mux.HandleFunc(prefix, func(w http.ResponseWriter, r *http.Request) {
			p.ClientConfiguration(w, r)
		})
	}
	return mux
}
