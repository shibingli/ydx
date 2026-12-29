package federation

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	corefederation "github.com/shibingli/ydx/auth/protocol/federation"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// SuccessHandler handles a completed federated login. | SuccessHandler 处理已完成的联合登录。
type SuccessHandler func(w http.ResponseWriter, r *http.Request, result *corefederation.LoginResult)

// FailureHandler handles a rejected or failed federated login. The error is already free of client
// secrets and raw tokens. | FailureHandler 处理被拒绝或失败的联合登录。错误中已不含客户端密钥或原始
// 令牌。
type FailureHandler func(w http.ResponseWriter, r *http.Request, err error)

// BrokerConfig configures an HTTP Broker. | BrokerConfig 配置 HTTP Broker。
type BrokerConfig struct {
	// Service is the ydx auth service. | Service 是 ydx auth 服务。
	Service *auth.Service
	// Providers maps route names to providers. | Providers 把路由名称映射到提供方。
	Providers map[string]*corefederation.Provider
	// StateStore stores authorization state; the default is a MemoryStateStore. |
	// StateStore 保存授权 state；默认是 MemoryStateStore。
	StateStore corefederation.StateStore
	// HTTPClient is the fallback provider HTTP client. | HTTPClient 是提供方 HTTP 回退客户端。
	HTTPClient *http.Client
	// StateTTL is the authorization state lifetime. | StateTTL 是授权 state 有效期。
	StateTTL time.Duration
	// LinkByEmail enables account linking by verified upstream email only. |
	// LinkByEmail 仅启用按已验证上游邮箱关联账号。
	LinkByEmail bool
	// SuccessRedirect is the post-login redirect target. | SuccessRedirect 是登录后重定向目标。
	SuccessRedirect string
	// ClientID is recorded on created sessions; the default is "federation". |
	// ClientID 记录在新建会话上，默认值为 "federation"。
	ClientID string
	// SuccessHandler overrides the default success redirect. | SuccessHandler 覆盖默认成功重定向。
	SuccessHandler SuccessHandler
	// FailureHandler overrides the default JSON failure response. | FailureHandler 覆盖默认 JSON 失败响应。
	FailureHandler FailureHandler
	// Now overrides the broker clock. | Now 替换代理时钟。
	Now func() time.Time
	// DiscoveryTTL is the default OIDC discovery cache lifetime. | DiscoveryTTL 是默认 OIDC 发现缓存
	// 有效期。
	DiscoveryTTL time.Duration
	// DiscoveryTTLMin clamps the effective discovery cache lifetime from below. |
	// DiscoveryTTLMin 从下方限制生效的发现缓存有效期。
	DiscoveryTTLMin time.Duration
	// DiscoveryTTLMax clamps the effective discovery cache lifetime from above. |
	// DiscoveryTTLMax 从上方限制生效的发现缓存有效期。
	DiscoveryTTLMax time.Duration
	// DiscoveryJitter randomizes each cache lifetime by +/- this fraction. | DiscoveryJitter
	// 按该比例正负随机化每次缓存有效期。
	DiscoveryJitter float64
	// DiscoveryMaxStale bounds stale fallback after a failed refresh. | DiscoveryMaxStale 限制刷新
	// 失败后的过期回退。
	DiscoveryMaxStale time.Duration
	// BindingCookie is the browser binding cookie name. | BindingCookie 是浏览器绑定 Cookie 的名称。
	BindingCookie string
	// BindingSameSite selects the binding cookie's SameSite mode; zero uses Lax. Providers
	// returning response_mode=form_post need None together with HTTPS. | BindingSameSite 选择绑定
	// Cookie 的 SameSite 模式；零值使用 Lax。使用 response_mode=form_post 的提供方需要 None 并配合
	// HTTPS。
	BindingSameSite http.SameSite
}

// Broker wraps the transport-neutral federation broker with net/http handlers. | Broker 用 net/http
// 处理器包装传输无关的联合登录代理。
type Broker struct {
	// core is the transport-neutral broker. | core 是传输无关的代理。
	core *corefederation.Broker
	// successHandler overrides the default success redirect. | successHandler 覆盖默认成功重定向。
	successHandler SuccessHandler
	// failureHandler overrides the default JSON failure response. | failureHandler 覆盖默认 JSON 失败响应。
	failureHandler FailureHandler
}

// NewBroker validates config and returns an HTTP broker. | NewBroker 校验配置并返回 HTTP 代理。
func NewBroker(config BrokerConfig) (*Broker, error) {
	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient = DefaultHTTPClient()
	}
	core, err := corefederation.NewBroker(corefederation.BrokerConfig{
		Service:           config.Service,
		Providers:         config.Providers,
		StateStore:        config.StateStore,
		HTTPClient:        WrapHTTPClient(httpClient),
		StateTTL:          config.StateTTL,
		LinkByEmail:       config.LinkByEmail,
		SuccessRedirect:   config.SuccessRedirect,
		ClientID:          config.ClientID,
		Now:               config.Now,
		DiscoveryTTL:      config.DiscoveryTTL,
		DiscoveryTTLMin:   config.DiscoveryTTLMin,
		DiscoveryTTLMax:   config.DiscoveryTTLMax,
		DiscoveryJitter:   config.DiscoveryJitter,
		DiscoveryMaxStale: config.DiscoveryMaxStale,
		BindingCookie:     config.BindingCookie,
		BindingSameSite:   coreSameSite(config.BindingSameSite),
	})
	if err != nil {
		return nil, err
	}
	return &Broker{core: core, successHandler: config.SuccessHandler, failureHandler: config.FailureHandler}, nil
}

// Core returns the transport-neutral broker. | Core 返回传输无关的代理。
func (b *Broker) Core() *corefederation.Broker {
	if b == nil {
		return nil
	}
	return b.core
}

// RegisterProvider registers or replaces a provider under name. | RegisterProvider 在 name 下注册或
// 替换提供方。
func (b *Broker) RegisterProvider(name string, provider *corefederation.Provider) error {
	if b == nil {
		return errs.Detail(corefederation.ErrInvalidConfig, "broker is nil | 代理为空")
	}
	return b.core.RegisterProvider(name, provider)
}

// LoginHandler returns a net/http handler for one provider's login redirect. | LoginHandler 返回单个
// 提供方登录重定向的 net/http 处理器。
func (b *Broker) LoginHandler(provider string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		if err := b.login(w, r, provider); err != nil {
			b.fail(w, r, provider, err)
		}
	})
}

// CallbackHandler returns a net/http handler for one provider's callback. | CallbackHandler 返回单个
// 提供方回调的 net/http 处理器。
func (b *Broker) CallbackHandler(provider string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
			return
		}
		if err := b.callback(w, r, provider); err != nil {
			b.fail(w, r, provider, err)
		}
	})
}

// HTTPHandler returns a native net/http handler mounting the same routes as Register under prefix. |
// HTTPHandler 返回在 prefix 下挂载与 Register 相同路由的原生 net/http 处理器。
func (b *Broker) HTTPHandler(prefix string) http.Handler {
	if b == nil || b.core == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})
	}
	base := normalizePrefix(prefix)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provider, action, ok := matchHTTPRoute(base, r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch action {
		case "login":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, http.MethodGet)
				return
			}
			if err := b.login(w, r, provider); err != nil {
				b.fail(w, r, provider, err)
			}
		case "callback":
			if r.Method != http.MethodGet && r.Method != http.MethodPost {
				methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
				return
			}
			if err := b.callback(w, r, provider); err != nil {
				b.fail(w, r, provider, err)
			}
		default:
			http.NotFound(w, r)
		}
	})
}

// login starts one login and writes the redirect and binding cookie. | login 开始一次登录并写出重定向与
// 绑定 Cookie。
func (b *Broker) login(w http.ResponseWriter, r *http.Request, providerName string) error {
	binding := ""
	if cookie, err := r.Cookie(b.core.BindingCookie); err == nil {
		binding = cookie.Value
	}
	start, err := b.core.Login(r.Context(), providerName, binding)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     b.core.BindingCookie,
		Value:    start.Binding,
		Path:     "/",
		MaxAge:   start.MaxAge,
		Expires:  start.Expires,
		HttpOnly: true,
		Secure:   bindingSecure(r, start.SameSite),
		SameSite: httpSameSite(start.SameSite),
	})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	http.Redirect(w, r, start.URL, http.StatusFound)
	return nil
}

// callback completes one login and writes the session cookie and redirect. | callback 完成一次登录并
// 写出会话 Cookie 与重定向。
func (b *Broker) callback(w http.ResponseWriter, r *http.Request, providerName string) error {
	binding := ""
	if cookie, err := r.Cookie(b.core.BindingCookie); err == nil {
		binding = cookie.Value
	}
	values, err := callbackValues(w, r)
	if err != nil {
		return err
	}
	result, err := b.core.Callback(r.Context(), providerName, values, binding, clientInfo(r))
	if err != nil {
		return err
	}
	http.SetCookie(w, httpSessionCookie(b.core.Service.Sessions().Cookie(result.Session)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if b.successHandler != nil {
		b.successHandler(w, r, result)
		return nil
	}
	target := b.core.SuccessRedirect
	if target == "" {
		target = "/"
	}
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

// fail records the failure audit and writes the configured or default failure response. | fail 记录
// 失败审计并写出已配置或默认的失败响应。
func (b *Broker) fail(w http.ResponseWriter, r *http.Request, providerName string, err error) {
	b.core.RecordFailure(r.Context(), providerName, err, clientInfo(r))
	if b.failureHandler != nil {
		b.failureHandler(w, r, err)
		return
	}
	status := failureStatus(err)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body, _ := json.Marshal(map[string]string{"error": corefederation.FailureCode(err)})
	_, _ = w.Write(body)
}

// callbackValues parses query and bounded form values. | callbackValues 解析查询与受限表单值。
func callbackValues(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	if r == nil {
		return nil, corefederation.ErrInvalidRequest
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxProviderResponse)
	}
	if err := r.ParseForm(); err != nil {
		return nil, errs.Detail(corefederation.ErrInvalidRequest, "cannot parse callback form | 无法解析回调表单")
	}
	return r.Form, nil
}

// failureStatus maps an error to an HTTP status without leaking provider details. | failureStatus
// 把错误映射为 HTTP 状态，且不泄露提供方细节。
func failureStatus(err error) int {
	switch {
	case errors.Is(err, corefederation.ErrProviderDenied):
		return http.StatusUnauthorized
	case errors.Is(err, corefederation.ErrStateExpired), errors.Is(err, corefederation.ErrStateMismatch),
		errors.Is(err, corefederation.ErrMissingCode), errors.Is(err, corefederation.ErrInvalidRequest),
		errors.Is(err, corefederation.ErrNonceMismatch):
		return http.StatusBadRequest
	case errors.Is(err, corefederation.ErrProviderNotFound):
		return http.StatusNotFound
	case errors.Is(err, corefederation.ErrAccountLinkConflict):
		return http.StatusConflict
	case errors.Is(err, auth.ErrAccountDisabled), errors.Is(err, auth.ErrAccountLocked), errors.Is(err, auth.ErrAccountPending):
		return http.StatusForbidden
	case errors.Is(err, corefederation.ErrProviderConfig):
		return http.StatusInternalServerError
	case errors.Is(err, corefederation.ErrTokenExchange), errors.Is(err, corefederation.ErrUserInfo), errors.Is(err, corefederation.ErrTransport):
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

// methodNotAllowed writes a 405 response with an Allow header. | methodNotAllowed 写入带 Allow 头的
// 405 响应。
func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusMethodNotAllowed)
	_, _ = w.Write([]byte(`{"error":"method_not_allowed"}`))
}

// normalizePrefix normalizes an application route prefix. | normalizePrefix 规范应用路由前缀。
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

// matchHTTPRoute extracts provider and action from a native handler path. | matchHTTPRoute
// 从原生处理器路径提取提供方与动作。
func matchHTTPRoute(base, path string) (string, string, bool) {
	var rest string
	if base == "" {
		if !strings.HasPrefix(path, "/") {
			return "", "", false
		}
		rest = strings.TrimPrefix(path, "/")
	} else {
		if !strings.HasPrefix(path, base+"/") {
			return "", "", false
		}
		rest = strings.TrimPrefix(path, base+"/")
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	switch parts[1] {
	case "login", "callback":
		return parts[0], parts[1], true
	default:
		return "", "", false
	}
}

// bindingSecure reports whether the binding cookie must be Secure. SameSite=None is rejected by
// browsers without Secure, so that mode forces it even on plain HTTP. | bindingSecure 报告绑定
// Cookie 是否必须为 Secure。浏览器拒绝没有 Secure 的 SameSite=None，因此该模式即使在明文 HTTP 上也
// 强制 Secure。
func bindingSecure(r *http.Request, sameSite corefederation.SameSite) bool {
	if sameSite == corefederation.SameSiteNone {
		return true
	}
	if r == nil {
		return false
	}
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// clientInfo projects the transport metadata of r. | clientInfo 投影 r 的传输元数据。
func clientInfo(r *http.Request) *auth.ClientInfo {
	if r == nil {
		return nil
	}
	return &auth.ClientInfo{IP: r.RemoteAddr, UserAgent: r.UserAgent(), DeviceID: r.Header.Get("X-Device-ID")}
}

// httpSessionCookie converts the transport-neutral session cookie. | httpSessionCookie 转换与传输无关
// 的会话 Cookie。
func httpSessionCookie(cookie *auth.SessionCookie) *http.Cookie {
	if cookie == nil {
		return &http.Cookie{MaxAge: -1}
	}
	return &http.Cookie{
		Name: cookie.Name, Value: cookie.Value, Path: cookie.Path, Domain: cookie.Domain,
		Expires: cookie.Expires, MaxAge: cookie.MaxAge, HttpOnly: cookie.HTTPOnly,
		Secure: cookie.Secure, SameSite: httpSameSiteFromAuth(cookie.SameSite),
	}
}

// httpSameSite maps the core SameSite mode. | httpSameSite 映射核心 SameSite 模式。
func httpSameSite(mode corefederation.SameSite) http.SameSite {
	switch mode {
	case corefederation.SameSiteStrict:
		return http.SameSiteStrictMode
	case corefederation.SameSiteNone:
		return http.SameSiteNoneMode
	case corefederation.SameSiteLax:
		return http.SameSiteLaxMode
	default:
		return http.SameSiteDefaultMode
	}
}

// httpSameSiteFromAuth maps the auth SameSite mode. | httpSameSiteFromAuth 映射 auth SameSite 模式。
func httpSameSiteFromAuth(mode auth.SameSite) http.SameSite {
	switch mode {
	case auth.SameSiteStrict:
		return http.SameSiteStrictMode
	case auth.SameSiteNone:
		return http.SameSiteNoneMode
	case auth.SameSiteLax:
		return http.SameSiteLaxMode
	default:
		return http.SameSiteDefaultMode
	}
}

// coreSameSite maps a net/http SameSite mode into the core mode. | coreSameSite 把 net/http SameSite
// 模式映射为核心模式。
func coreSameSite(mode http.SameSite) corefederation.SameSite {
	switch mode {
	case http.SameSiteStrictMode:
		return corefederation.SameSiteStrict
	case http.SameSiteNoneMode:
		return corefederation.SameSiteNone
	case http.SameSiteLaxMode:
		return corefederation.SameSiteLax
	default:
		return corefederation.SameSiteDefault
	}
}
