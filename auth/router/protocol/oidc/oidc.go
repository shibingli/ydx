// Package oidc adapts the github.com/shibingli/ydx/auth/protocol/oidc provider to net/http and the
// YD router. The protocol core is transport-neutral; this package owns HTTP request parsing,
// response writing, cookies, redirects, status codes and http.Handler entry points, and provides
// the OpenID Connect relying party. | Package oidc 把
// github.com/shibingli/ydx/auth/protocol/oidc 提供方适配到 net/http 与 YD 路由。协议核心与传输
// 无关；本包负责 HTTP 请求解析、响应写出、Cookie、重定向、状态码、http.Handler 入口，并提供
// OpenID Connect 依赖方。
package oidc

import (
	"net/http"

	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	coreoidc "github.com/shibingli/ydx/auth/protocol/oidc"
	routeroauth2 "github.com/shibingli/ydx/auth/router/protocol/oauth2"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Options configures the HTTP handler. | Options 配置 HTTP 处理器。
type Options struct {
	// Fetcher overrides the outbound fetcher installed on the provider. Nil installs an HTTP
	// fetcher when the provider has none. | Fetcher 覆盖安装在提供方上的出站抓取器。空值在提供方
	// 没有抓取器时安装 HTTP 抓取器。
	Fetcher coreoauth2.Fetcher
	// MaxBodyBytes caps registration request bodies; zero means one mebibyte. | MaxBodyBytes 限制注册
	// 请求正文；零值表示 1 MiB。
	MaxBodyBytes int64
}

// Handler mounts the OpenID Provider on net/http and the YD router. | Handler 把 OpenID 提供方
// 挂载到 net/http 与 YD 路由。
type Handler struct {
	provider *coreoidc.Provider
	opts     Options
}

// NewHandler returns an HTTP handler for provider. | NewHandler 返回 provider 的 HTTP 处理器。
func NewHandler(provider *coreoidc.Provider, opts Options) *Handler {
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 1 << 20
	}
	h := &Handler{provider: provider, opts: opts}
	if provider != nil {
		if opts.Fetcher != nil {
			provider.SetFetcher(opts.Fetcher)
		} else if provider.Config().Fetcher == nil {
			provider.SetFetcher(routeroauth2.NewHTTPFetcher(nil))
		}
	}
	return h
}

// Provider returns the wrapped protocol provider. | Provider 返回被包装的协议提供方。
func (h *Handler) Provider() *coreoidc.Provider {
	if h == nil {
		return nil
	}
	return h.provider
}

// Config returns the provider configuration. | Config 返回提供方配置。
func (h *Handler) Config() coreoidc.ProviderConfig {
	if h == nil || h.provider == nil {
		return coreoidc.ProviderConfig{}
	}
	return h.provider.Config()
}

// HTTPHandler returns a complete net/http handler for every OpenID Provider endpoint. | HTTPHandler
// 返回包含全部 OpenID 提供方端点的 net/http 处理器。
func (h *Handler) HTTPHandler() http.Handler {
	if h == nil || h.provider == nil {
		return http.NotFoundHandler()
	}
	p := h.provider
	config := p.Config()
	mux := http.NewServeMux()
	mux.HandleFunc(p.Path(config.DiscoveryPath), h.Discovery)
	mux.HandleFunc(p.Path(config.JWKSPath), h.JWKS)
	mux.HandleFunc(p.Path(config.UserInfoPath), h.UserInfo)
	if config.EnableLogout {
		mux.HandleFunc(p.Path(config.EndSessionPath), h.EndSession)
	}
	if config.SessionManagement {
		mux.HandleFunc(p.Path(config.CheckSessionPath), h.CheckSession)
	}
	if config.FrontchannelLogout {
		mux.HandleFunc(p.Path(config.FrontchannelLogoutPath), h.FrontchannelLogout)
	}
	if config.BackchannelLogout {
		mux.HandleFunc(p.Path(config.BackchannelLogoutPath), h.BackchannelLogout)
	}
	if config.EnableRegistration {
		mux.HandleFunc(p.Path(config.RegistrationPath), h.RegisterClient)
		prefix := p.Path(config.RegistrationPath) + "/"
		mux.HandleFunc(prefix, h.ClientConfiguration)
	}
	return mux
}

// Register mounts the OpenID Provider endpoints on r. The OAuth endpoints are mounted separately by
// oauth2.Register; mounting both is the normal composition. | Register 把 OpenID 提供方端点挂载到
// r。OAuth 端点由 oauth2.Register 单独挂载；同时挂载两者是常规组合。
func Register(r *ydxrouter.Router, handler *Handler) {
	if r == nil || handler == nil || handler.provider == nil {
		return
	}
	p := handler.provider
	config := p.Config()
	r.HandleRaw(http.MethodGet, p.Path(config.DiscoveryPath), handler.Discovery)
	r.HandleRaw(http.MethodGet, p.Path(config.JWKSPath), handler.JWKS)
	r.HandleRaw(http.MethodGet, p.Path(config.UserInfoPath), handler.UserInfo)
	r.HandleRaw(http.MethodPost, p.Path(config.UserInfoPath), handler.UserInfo)
	if config.EnableLogout {
		r.HandleRaw(http.MethodGet, p.Path(config.EndSessionPath), handler.EndSession)
		r.HandleRaw(http.MethodPost, p.Path(config.EndSessionPath), handler.EndSession)
	}
	if config.SessionManagement {
		r.HandleRaw(http.MethodGet, p.Path(config.CheckSessionPath), handler.CheckSession)
	}
	if config.FrontchannelLogout {
		r.HandleRaw(http.MethodGet, p.Path(config.FrontchannelLogoutPath), handler.FrontchannelLogout)
	}
	if config.BackchannelLogout {
		r.HandleRaw(http.MethodPost, p.Path(config.BackchannelLogoutPath), handler.BackchannelLogout)
	}
	if config.EnableRegistration {
		r.HandleRaw(http.MethodPost, p.Path(config.RegistrationPath), handler.RegisterClient)
		management := p.Path(config.RegistrationPath) + "/:client_id"
		routerHandler := func(c *ydxrouter.Ctx) { handler.ClientConfiguration(c.Writer, c.Request) }
		r.Handle(http.MethodGet, management, routerHandler)
		r.Handle(http.MethodPut, management, routerHandler)
		r.Handle(http.MethodDelete, management, routerHandler)
	}
}
