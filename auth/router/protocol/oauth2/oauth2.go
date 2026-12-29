// Package oauth2 adapts the github.com/shibingli/ydx/auth/protocol/oauth2 authorization server to
// net/http and the YD router. The protocol core is transport-neutral; this package owns HTTP
// request parsing, response writing, cookies, redirects, status codes and http.Handler entry
// points and provides the OAuth 2.1 HTTP client implementation. | Package oauth2 把
// github.com/shibingli/ydx/auth/protocol/oauth2 授权服务器适配到 net/http 与 YD 路由。协议核心与
// 传输无关；本包负责 HTTP 请求解析、响应写出、Cookie、重定向、状态码、http.Handler 入口，并提供
// OAuth 2.1 HTTP 客户端实现。
package oauth2

import (
	"context"
	"net/http"
	"time"

	"github.com/shibingli/ydx/auth"
	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	ydxrouter "github.com/shibingli/ydx/router"
)

// Authenticator resolves the resource owner at the authorization endpoint. | Authenticator 在授权
// 端点解析资源所有者。
//
// Returning ErrLoginRequired makes the handler redirect to Options.LoginURL, or call
// Options.LoginHandler when set. | 返回 ErrLoginRequired 会让处理器跳转到 Options.LoginURL，或在
// 设置了 Options.LoginHandler 时调用它。
type Authenticator interface {
	// Authenticate returns the current principal, ErrLoginRequired or another error. | Authenticate
	// 返回当前主体、ErrLoginRequired 或其他错误。
	Authenticate(ctx context.Context, w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest) (*auth.Principal, error)
}

// AuthenticatorFunc adapts a function to Authenticator. | AuthenticatorFunc 把函数适配为
// Authenticator。
type AuthenticatorFunc func(ctx context.Context, w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest) (*auth.Principal, error)

// Authenticate calls f. | Authenticate 调用 f。
func (f AuthenticatorFunc) Authenticate(ctx context.Context, w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest) (*auth.Principal, error) {
	return f(ctx, w, r, req)
}

// ConsentHandler decides whether a principal authorizes a client's scopes. | ConsentHandler 决定
// 主体是否授权客户端的作用域。
//
// The returned scopes are the granted subset; an empty slice denies the request. A nil result keeps
// the requested scopes. | 返回的作用域是授予的子集；空切片表示拒绝。nil 结果保留请求作用域。
type ConsentHandler interface {
	// Consent returns the granted scopes, or ErrAccessDenied. | Consent 返回授予的作用域，或
	// ErrAccessDenied。
	Consent(ctx context.Context, w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest, principal *auth.Principal) ([]string, error)
}

// ConsentFunc adapts a function to ConsentHandler. | ConsentFunc 把函数适配为 ConsentHandler。
type ConsentFunc func(ctx context.Context, w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest, principal *auth.Principal) ([]string, error)

// Consent calls f. | Consent 调用 f。
func (f ConsentFunc) Consent(ctx context.Context, w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest, principal *auth.Principal) ([]string, error) {
	return f(ctx, w, r, req, principal)
}

// Options configures the HTTP handler. | Options 配置 HTTP 处理器。
type Options struct {
	// Authenticator resolves the resource owner; nil makes the authorization endpoint require
	// login. | Authenticator 解析资源所有者；空值使授权端点要求登录。
	Authenticator Authenticator
	// Consent decides scope grants; nil grants the requested scopes automatically. | Consent 决定
	// 作用域授予；空值自动授予请求作用域。
	Consent ConsentHandler
	// LoginURL receives an unauthenticated browser with a return_to parameter. | LoginURL 接收带
	// return_to 参数的未认证浏览器。
	LoginURL string
	// LoginHandler can render a login page directly instead of redirecting. | LoginHandler 可直接
	// 渲染登录页而无需跳转。
	LoginHandler http.HandlerFunc
	// ErrorHandler renders unexpected handler failures. | ErrorHandler 渲染处理器意外失败。
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)
	// Fetcher overrides the outbound fetcher installed on the protocol server. Nil installs an
	// HTTP fetcher when the server has none. | Fetcher 覆盖安装在协议服务器上的出站抓取器。空值在
	// 服务器没有抓取器时安装 HTTP 抓取器。
	Fetcher coreoauth2.Fetcher
	// MaxFormBodyBytes caps form-encoded bodies accepted by POST endpoints; zero means one
	// mebibyte. | MaxFormBodyBytes 限制 POST 端点接受的表单正文；零值表示 1 MiB。
	MaxFormBodyBytes int64
}

// Handler mounts the protocol server on net/http and the YD router. | Handler 把协议服务器挂载到
// net/http 与 YD 路由。
type Handler struct {
	server *coreoauth2.Server
	opts   Options
}

// NewHandler returns an HTTP handler for server. | NewHandler 返回 server 的 HTTP 处理器。
func NewHandler(server *coreoauth2.Server, opts Options) *Handler {
	if opts.MaxFormBodyBytes <= 0 {
		opts.MaxFormBodyBytes = 1 << 20
	}
	h := &Handler{server: server, opts: opts}
	if server != nil {
		if opts.Fetcher != nil {
			server.SetFetcher(opts.Fetcher)
		} else if server.Config().Fetcher == nil {
			server.SetFetcher(NewHTTPFetcher(nil))
		}
	}
	return h
}

// Server returns the wrapped protocol server. | Server 返回被包装的协议服务器。
func (h *Handler) Server() *coreoauth2.Server {
	if h == nil {
		return nil
	}
	return h.server
}

// Config returns the protocol server configuration. | Config 返回协议服务器配置。
func (h *Handler) Config() coreoauth2.ServerConfig {
	if h == nil || h.server == nil {
		return coreoauth2.ServerConfig{}
	}
	return h.server.Config()
}

// SetAuthenticator replaces the resource-owner authenticator. | SetAuthenticator 替换资源所有者认证器。
func (h *Handler) SetAuthenticator(authenticator Authenticator) {
	if h != nil {
		h.opts.Authenticator = authenticator
	}
}

// SetLoginURL sets the login redirect target. | SetLoginURL 设置登录跳转目标。
func (h *Handler) SetLoginURL(loginURL string) {
	if h != nil {
		h.opts.LoginURL = loginURL
	}
}

// SetLoginHandler sets the login page renderer. | SetLoginHandler 设置登录页渲染器。
func (h *Handler) SetLoginHandler(handler http.HandlerFunc) {
	if h != nil {
		h.opts.LoginHandler = handler
	}
}

// SetConsentHandler replaces the consent handler. | SetConsentHandler 替换同意处理器。
func (h *Handler) SetConsentHandler(consent ConsentHandler) {
	if h != nil {
		h.opts.Consent = consent
	}
}

// Endpoint returns the absolute URL for an endpoint path. | Endpoint 返回端点路径的绝对 URL。
func (h *Handler) Endpoint(path string) string {
	if h == nil || h.server == nil {
		return ""
	}
	return h.server.Endpoint(path)
}

// Path returns the mounted path for an endpoint path. | Path 返回端点路径的挂载路径。
func (h *Handler) Path(path string) string {
	if h == nil || h.server == nil {
		return ""
	}
	return h.server.Path(path)
}

// Issuer returns the issuer identifier. | Issuer 返回签发方标识。
func (h *Handler) Issuer() string {
	if h == nil || h.server == nil {
		return ""
	}
	return h.server.Issuer()
}

// Now returns the current protocol time in UTC. | Now 返回当前协议时间的 UTC 取值。
func (h *Handler) Now() time.Time {
	if h == nil || h.server == nil {
		return time.Time{}
	}
	return h.server.Now()
}

// MetadataDocument builds the RFC 8414 metadata document. | MetadataDocument 构建 RFC 8414 元数据文档。
func (h *Handler) MetadataDocument() *coreoauth2.ServerMetadata {
	if h == nil || h.server == nil {
		return nil
	}
	return h.server.MetadataDocument()
}

// ValidateAccessToken validates an opaque or JWT access token. | ValidateAccessToken 校验不透明或
// JWT 访问令牌。
func (h *Handler) ValidateAccessToken(ctx context.Context, raw string) (*coreoauth2.AccessToken, error) {
	if h == nil || h.server == nil {
		return nil, coreoauth2.ErrInvalidConfig
	}
	return h.server.ValidateAccessToken(ctx, raw)
}

// ApproveDevice marks a device grant approved by principal. | ApproveDevice 把设备许可标记为由
// principal 批准。
func (h *Handler) ApproveDevice(ctx context.Context, userCode string, principal *auth.Principal) error {
	if h == nil || h.server == nil {
		return coreoauth2.ErrInvalidConfig
	}
	return h.server.ApproveDevice(ctx, userCode, principal)
}

// DenyDevice marks a device grant denied. | DenyDevice 把设备许可标记为拒绝。
func (h *Handler) DenyDevice(ctx context.Context, userCode string) error {
	if h == nil || h.server == nil {
		return coreoauth2.ErrInvalidConfig
	}
	return h.server.DenyDevice(ctx, userCode)
}

// SetTokenEnricher installs a token-response enricher. | SetTokenEnricher 安装令牌响应增强器。
func (h *Handler) SetTokenEnricher(enricher coreoauth2.TokenEnricher) {
	if h != nil && h.server != nil {
		h.server.SetTokenEnricher(enricher)
	}
}

// SetAuthorizationEnricher installs an authorization-response enricher. | SetAuthorizationEnricher
// 安装授权响应增强器。
func (h *Handler) SetAuthorizationEnricher(enricher coreoauth2.AuthorizationEnricher) {
	if h != nil && h.server != nil {
		h.server.SetAuthorizationEnricher(enricher)
	}
}

// SetDPoPVerifier replaces the DPoP proof verifier. | SetDPoPVerifier 替换 DPoP 证明校验器。
func (h *Handler) SetDPoPVerifier(verifier coreoauth2.DPoPVerifier) {
	if h != nil && h.server != nil {
		h.server.SetDPoPVerifier(verifier)
	}
}

// SetJWKSURI publishes a JWK Set URI in metadata. | SetJWKSURI 在元数据中发布 JWK Set URI。
func (h *Handler) SetJWKSURI(uri string) {
	if h != nil && h.server != nil {
		h.server.SetJWKSURI(uri)
	}
}

// SetRegistrationEndpoint publishes a dynamic-registration endpoint in metadata. |
// SetRegistrationEndpoint 在元数据中发布动态注册端点。
func (h *Handler) SetRegistrationEndpoint(endpoint string) {
	if h != nil && h.server != nil {
		h.server.SetRegistrationEndpoint(endpoint)
	}
}

// RegisterClientSecret persists a secret issued by dynamic registration. | RegisterClientSecret 保存
// 动态注册签发的密钥。
func (h *Handler) RegisterClientSecret(ctx context.Context, clientID, secret string) error {
	if h == nil || h.server == nil {
		return coreoauth2.ErrInvalidConfig
	}
	return h.server.RegisterClientSecret(ctx, clientID, secret)
}

// ClientSecretJWTEnabled reports whether client_secret_jwt authentication is enabled. |
// ClientSecretJWTEnabled 报告是否启用 client_secret_jwt 认证。
func (h *Handler) ClientSecretJWTEnabled() bool {
	return h != nil && h.server != nil && h.server.ClientSecretJWTEnabled()
}

// ClientSecretJWTRegistrarEnabled reports whether dynamic registration can persist a
// client_secret_jwt secret. | ClientSecretJWTRegistrarEnabled 报告动态注册能否保存
// client_secret_jwt 密钥。
func (h *Handler) ClientSecretJWTRegistrarEnabled() bool {
	return h != nil && h.server != nil && h.server.ClientSecretJWTRegistrarEnabled()
}

// ClientSecretJWTSigningAlgs returns the accepted client_secret_jwt signing algorithms. |
// ClientSecretJWTSigningAlgs 返回接受的 client_secret_jwt 签名算法。
func (h *Handler) ClientSecretJWTSigningAlgs() []string {
	if h == nil || h.server == nil {
		return nil
	}
	return h.server.ClientSecretJWTSigningAlgs()
}

// HTTPHandler returns a complete net/http handler for every endpoint. | HTTPHandler 返回包含所有
// 端点的 net/http 处理器。
func (h *Handler) HTTPHandler() http.Handler {
	if h == nil || h.server == nil {
		return http.NotFoundHandler()
	}
	config := h.server.Config()
	mux := http.NewServeMux()
	mux.HandleFunc(h.server.Path(config.AuthorizationPath), h.Authorize)
	mux.HandleFunc(h.server.Path(config.TokenPath), h.Token)
	mux.HandleFunc(h.server.Path(config.IntrospectionPath), h.Introspect)
	mux.HandleFunc(h.server.Path(config.RevocationPath), h.Revoke)
	mux.HandleFunc(h.server.Path(config.MetadataPath), h.Metadata)
	if !config.DisableDeviceFlow {
		mux.HandleFunc(h.server.Path(config.DeviceAuthorizationPath), h.DeviceAuthorization)
		mux.HandleFunc(h.server.Path(config.DeviceVerificationPath), h.DeviceVerification)
	}
	mux.HandleFunc(h.server.Path(config.PARPath), h.PAR)
	return mux
}

// Register mounts every OAuth 2.1 endpoint on r. | Register 把所有 OAuth 2.1 端点挂载到 r。
func Register(r *ydxrouter.Router, handler *Handler) {
	if r == nil || handler == nil || handler.server == nil {
		return
	}
	server := handler.server
	config := server.Config()
	r.HandleRaw(http.MethodGet, server.Path(config.AuthorizationPath), handler.Authorize)
	r.HandleRaw(http.MethodPost, server.Path(config.AuthorizationPath), handler.Authorize)
	r.HandleRaw(http.MethodPost, server.Path(config.TokenPath), handler.Token)
	r.HandleRaw(http.MethodPost, server.Path(config.IntrospectionPath), handler.Introspect)
	r.HandleRaw(http.MethodPost, server.Path(config.RevocationPath), handler.Revoke)
	r.HandleRaw(http.MethodGet, server.Path(config.MetadataPath), handler.Metadata)
	if !config.DisableDeviceFlow {
		r.HandleRaw(http.MethodPost, server.Path(config.DeviceAuthorizationPath), handler.DeviceAuthorization)
		r.HandleRaw(http.MethodGet, server.Path(config.DeviceVerificationPath), handler.DeviceVerification)
		r.HandleRaw(http.MethodPost, server.Path(config.DeviceVerificationPath), handler.DeviceVerification)
	}
	r.HandleRaw(http.MethodPost, server.Path(config.PARPath), handler.PAR)
}
