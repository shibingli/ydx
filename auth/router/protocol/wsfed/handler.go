package wsfed

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/saml"
	corewsfed "github.com/shibingli/ydx/auth/protocol/wsfed"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/xml"
)

// httpContextKey carries the current net/http request and writer to authenticators that need them. |
// httpContextKey 把当前 net/http 请求与写入器传递给需要它们的认证器。
type httpContextKey struct{}

// httpExchange pairs the response writer with its request. | httpExchange 把响应写入器与请求配对。
type httpExchange struct {
	writer  http.ResponseWriter
	request *http.Request
}

// withHTTP stores the HTTP exchange in ctx. | withHTTP 把 HTTP 交换存入 ctx。
func withHTTP(ctx context.Context, w http.ResponseWriter, r *http.Request) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, httpContextKey{}, &httpExchange{writer: w, request: r})
}

// HTTPAuthenticatorFunc authenticates a browser using both the protocol request and its HTTP
// exchange. It adapts to corewsfed.Authenticator and must be invoked through this package's
// handlers; direct core invocations fail closed. | HTTPAuthenticatorFunc 使用协议请求及其 HTTP 交换
// 认证浏览器。它适配为 corewsfed.Authenticator，必须经本包处理器调用；直接调用核心包会失败关闭。
type HTTPAuthenticatorFunc func(ctx context.Context, w http.ResponseWriter, r *http.Request, request *corewsfed.SignInRequest) (*auth.Principal, error)

// Authenticate implements corewsfed.Authenticator. | Authenticate 实现 corewsfed.Authenticator。
func (f HTTPAuthenticatorFunc) Authenticate(ctx context.Context, request *corewsfed.SignInRequest) (*auth.Principal, error) {
	if f == nil {
		return nil, corewsfed.ErrLoginRequired
	}
	exchange, _ := ctx.Value(httpContextKey{}).(*httpExchange)
	if exchange == nil {
		return nil, errs.Detail(corewsfed.ErrInvalidRequest, "HTTP authenticator invoked without an HTTP adapter | HTTP 认证器未在 HTTP 适配器中调用")
	}
	return f(ctx, exchange.writer, exchange.request, request)
}

// AdaptAuthenticator adapts a saml.Authenticator by mapping the sign-in request to a minimal SAML
// AuthnRequest. | AdaptAuthenticator 把 saml.Authenticator 适配为本地接口，将登录请求映射为最小
// SAML AuthnRequest。
func AdaptAuthenticator(authenticator saml.Authenticator) corewsfed.Authenticator {
	if authenticator == nil {
		return nil
	}
	return corewsfed.AuthenticatorFunc(func(ctx context.Context, request *corewsfed.SignInRequest) (*auth.Principal, error) {
		authnRequest := &saml.AuthnRequest{}
		if request != nil {
			authnRequest.Issuer = &saml.Issuer{Value: request.Wtrealm}
			authnRequest.AssertionConsumerServiceURL = request.Wreply
		}
		return authenticator.Authenticate(ctx, authnRequest)
	})
}

// HandlerOptions configures the HTTP behavior of a security token service. These settings replace
// the former STSConfig HTTP fields; register with RegisterSTSWithOptions (or build a Handler) to use
// them. | HandlerOptions 配置安全令牌服务的 HTTP 行为。这些设置取代原 STSConfig 的 HTTP 字段；使用
// RegisterSTSWithOptions（或构建 Handler）启用它们。
type HandlerOptions struct {
	// LoginHandler renders a login page instead of redirecting. | LoginHandler 渲染登录页而不是重定向。
	LoginHandler http.HandlerFunc
	// ErrorHandler renders failures; nil writes a WS-Federation fault. | ErrorHandler 渲染失败；空值写入
	// WS-Federation 故障。
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)
	// LoginURL receives unauthenticated browsers. | LoginURL 接收未认证浏览器。
	LoginURL string
}

// Handler serves the WS-Federation security token service endpoints over net/http. | Handler 经
// net/http 提供 WS-Federation 安全令牌服务端点。
type Handler struct {
	sts     *corewsfed.SecurityTokenService
	options HandlerOptions
}

// NewHandler returns a Handler over sts. | NewHandler 返回基于 sts 的 Handler。
func NewHandler(sts *corewsfed.SecurityTokenService, options HandlerOptions) *Handler {
	return &Handler{sts: sts, options: options}
}

// STS returns the wrapped security token service. | STS 返回被封装的令牌服务。
func (h *Handler) STS() *corewsfed.SecurityTokenService {
	if h == nil {
		return nil
	}
	return h.sts
}

// HandleSignIn handles wa=wsignin1.0. | HandleSignIn 处理 wa=wsignin1.0。
func (h *Handler) HandleSignIn(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.sts == nil {
		http.Error(w, "wsfed token service is not configured", http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	values, err := requestValues(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	outcome, err := h.sts.SignIn(withHTTP(r.Context(), w, r), values)
	if err != nil {
		if errors.Is(err, corewsfed.ErrLoginRequired) || errors.Is(err, saml.ErrLoginRequired) {
			h.login(w, r)
			return
		}
		h.fail(w, r, err)
		return
	}
	postForm(w, outcome.ReplyURL, outcome.Fields)
}

// HandleSignOut handles wa=wsignout1.0 and wa=wsignoutcleanup1.0. | HandleSignOut 处理
// wa=wsignout1.0 与 wa=wsignoutcleanup1.0。
func (h *Handler) HandleSignOut(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.sts == nil {
		http.Error(w, "wsfed token service is not configured", http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	values, err := requestValues(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	outcome, err := h.sts.SignOut(withHTTP(r.Context(), w, r), values)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if outcome.Completed {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}
	postForm(w, outcome.ReplyURL, outcome.Fields)
}

// MetadataHandler serves the federation metadata document. | MetadataHandler 提供联合元数据文档。
func (h *Handler) MetadataHandler(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.sts == nil {
		http.Error(w, "wsfed token service is not configured", http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := h.sts.MetadataXML()
	if err != nil {
		http.Error(w, "metadata error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/wsfederationmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// HTTPHandler returns a net/http multiplexer for the STS endpoints under prefix. | HTTPHandler 返回
// 在 prefix 下挂载 STS 端点的 net/http 多路复用器。
func (h *Handler) HTTPHandler(prefix string) http.Handler {
	if h == nil || h.sts == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "wsfed token service is not configured", http.StatusInternalServerError)
		})
	}
	config := h.sts.Config()
	mux := http.NewServeMux()
	mux.HandleFunc(joinPath(prefix, config.SignInPath), h.HandleSignIn)
	mux.HandleFunc(joinPath(prefix, config.SignOutPath), h.HandleSignOut)
	mux.HandleFunc(joinPath(prefix, config.MetadataPath), h.MetadataHandler)
	return mux
}

// login redirects or renders a login page. | login 重定向或渲染登录页。
func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if h.options.LoginHandler != nil {
		h.options.LoginHandler(w, r)
		return
	}
	if h.options.LoginURL != "" {
		location := h.options.LoginURL + "?return_to=" + url.QueryEscape(r.URL.String())
		http.Redirect(w, r, location, http.StatusFound)
		return
	}
	h.fail(w, r, corewsfed.ErrLoginRequired)
}

// fail renders a WS-Federation fault without leaking internal details. | fail 渲染不泄露内部细节的
// WS-Federation 故障。
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if h.options.ErrorHandler != nil {
		h.options.ErrorHandler(w, r, err)
		return
	}
	code := corewsfed.FaultCodeServerError
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, corewsfed.ErrInvalidRealm), errors.Is(err, saml.ErrInvalidAudience):
		code, status = corewsfed.FaultCodeAccessDenied, http.StatusForbidden
	case errors.Is(err, corewsfed.ErrInvalidRequest), errors.Is(err, corewsfed.ErrNoToken),
		errors.Is(err, corewsfed.ErrUnsupported), errors.Is(err, saml.ErrInvalidRequest):
		code, status = corewsfed.FaultCodeInvalidRequest, http.StatusBadRequest
	case errors.Is(err, corewsfed.ErrLoginRequired), errors.Is(err, saml.ErrLoginRequired),
		errors.Is(err, corewsfed.ErrInvalidSignature):
		code, status = corewsfed.FaultCodeAuthenticationFailed, http.StatusUnauthorized
	}
	fault := corewsfed.Fault{FaultCode: code, FaultString: faultString(code)}
	data, marshalErr := xml.Marshal(&fault)
	if marshalErr != nil {
		http.Error(w, "wsfed request rejected", status)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// faultString returns a generic description for code. | faultString 返回 code 的通用描述。
func faultString(code string) string {
	switch code {
	case corewsfed.FaultCodeInvalidRequest:
		return "The request is invalid. | 请求非法。"
	case corewsfed.FaultCodeAuthenticationFailed:
		return "Authentication is required. | 需要认证。"
	case corewsfed.FaultCodeAccessDenied:
		return "The relying party is not allowed. | 依赖方不被允许。"
	default:
		return "The token service failed. | 令牌服务失败。"
	}
}
