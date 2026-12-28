package router

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/shibingli/ydx/auth"
	ydxrouter "github.com/shibingli/ydx/router"
)

// SessionOptions configures the session middlewares. | SessionOptions 配置会话中间件。
type SessionOptions struct {
	// RequireSession rejects anonymous requests with 401 when true. | RequireSession 为 true 时以 401 拒绝匿名请求。
	RequireSession bool
	// EnforceCSRF rejects unsafe methods without a matching CSRF token. | EnforceCSRF 拒绝缺少匹配 CSRF 令牌的非安全方法。
	EnforceCSRF bool
	// ErrorHandler renders failures for the YD router; HTTPMiddleware ignores it. | ErrorHandler
	// 为 YD 路由渲染失败响应；HTTPMiddleware 忽略该字段。
	ErrorHandler func(c *ydxrouter.Ctx, err error)
	// RotateErrorHandler observes automatic rotation failures after a session was validated. The
	// request still proceeds with the validated session; benign concurrent-expiry errors are not
	// reported. | RotateErrorHandler 观察会话通过校验后的自动轮换失败。请求仍使用已校验会话继续；
	// 并发过期等良性错误不会上报。
	RotateErrorHandler func(err error)
}

// Middleware returns the YD router session middleware that resolves the session cookie. | Middleware
// 返回解析会话 Cookie 的 YD 路由会话中间件。
//
// The principal and the validated session are stored in the request context, so handlers can use
// auth.PrincipalFromRequest, PrincipalFromCtx or SessionFromCtx. A nil manager answers 500 and never
// runs the remaining chain. | 主体与已校验会话存入请求上下文，处理器可用 auth.PrincipalFromRequest、
// PrincipalFromCtx 或 SessionFromCtx 读取。manager 为空时返回 500，且绝不执行后续调用链。
func Middleware(manager *auth.SessionManager, opts SessionOptions) ydxrouter.Middleware {
	return func(c *ydxrouter.Ctx) {
		if manager == nil {
			failRouter(c, opts.ErrorHandler, http.StatusInternalServerError, auth.ErrInvalidConfig)
			return
		}
		if c == nil || c.Request == nil {
			return
		}
		session, err := sessionFromRequest(manager, c.Request)
		if err != nil {
			if !opts.RequireSession && sessionUnavailable(err) {
				c.Next()
				return
			}
			failRouter(c, opts.ErrorHandler, sessionStatus(err), err)
			return
		}
		if opts.EnforceCSRF && isUnsafeMethod(c.Request.Method) && !verifyRequestCSRF(manager, session, c.Request) {
			failRouter(c, opts.ErrorHandler, http.StatusForbidden, auth.ErrForbidden)
			return
		}
		session, rotated := manager.RotateIfDue(c.Request.Context(), session, opts.RotateErrorHandler)
		if rotated {
			c.SetCookie(httpCookie(manager.Cookie(session)))
		}
		principal, err := manager.Principal(c.Request.Context(), session)
		if err != nil {
			failRouter(c, opts.ErrorHandler, sessionStatus(err), err)
			return
		}
		c.Request = c.Request.WithContext(withSessionAndPrincipal(c.Request.Context(), session, principal))
		c.Next()
	}
}

// HTTPMiddleware returns the net/http equivalent of Middleware. | HTTPMiddleware 返回 Middleware 的
// net/http 等价物。
//
// A nil manager answers 500 and never calls next; a nil next behaves as http.NotFoundHandler. The
// SessionOptions.ErrorHandler field is ignored because it is router-specific. | manager 为空时返回 500
// 且绝不调用 next；next 为空时按 http.NotFoundHandler 处理。SessionOptions.ErrorHandler 字段是路由
// 专用的，在此被忽略。
func HTTPMiddleware(manager *auth.SessionManager, opts SessionOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if manager == nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeHTTPError(w, http.StatusInternalServerError, "internal server error")
			})
		}
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			session, err := sessionFromRequest(manager, r)
			if err != nil {
				if !opts.RequireSession && sessionUnavailable(err) {
					next.ServeHTTP(w, r)
					return
				}
				writeSessionHTTPError(w, err)
				return
			}
			if opts.EnforceCSRF && isUnsafeMethod(r.Method) && !verifyRequestCSRF(manager, session, r) {
				writeHTTPError(w, http.StatusForbidden, "forbidden")
				return
			}
			session, rotated := manager.RotateIfDue(r.Context(), session, opts.RotateErrorHandler)
			if rotated {
				http.SetCookie(w, httpCookie(manager.Cookie(session)))
			}
			principal, err := manager.Principal(r.Context(), session)
			if err != nil {
				writeHTTPError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			next.ServeHTTP(w, r.WithContext(withSessionAndPrincipal(r.Context(), session, principal)))
		})
	}
}

// ClientInfoFromRequest projects the transport metadata of r into auth.ClientInfo. | ClientInfoFromRequest
// 把 r 的传输元数据投影为 auth.ClientInfo。
func ClientInfoFromRequest(r *http.Request) *auth.ClientInfo {
	if r == nil {
		return nil
	}
	return &auth.ClientInfo{
		IP:        requestIP(r),
		UserAgent: r.UserAgent(),
		DeviceID:  r.Header.Get("X-Device-ID"),
	}
}

// requestIP extracts the direct peer address of r without trusting forwarding headers. | requestIP
// 提取 r 的直接对端地址，不信任转发头。
func requestIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

// sessionFromRequest validates the session cookie of r. | sessionFromRequest 校验 r 的会话 Cookie。
func sessionFromRequest(manager *auth.SessionManager, r *http.Request) (*auth.Session, error) {
	if r == nil {
		return nil, auth.ErrSessionNotFound
	}
	cookie, err := r.Cookie(manager.Config().CookieName)
	if err != nil || cookie.Value == "" {
		return nil, auth.ErrSessionNotFound
	}
	return manager.Validate(r.Context(), cookie.Value)
}

// verifyRequestCSRF reports whether r carries the session CSRF token. | verifyRequestCSRF 报告 r 是否
// 携带会话 CSRF 令牌。
func verifyRequestCSRF(manager *auth.SessionManager, session *auth.Session, r *http.Request) bool {
	return manager.VerifyCSRF(session, csrfToken(manager.Config(), r))
}

// csrfToken extracts the CSRF token from the configured header or form field. | csrfToken 从配置的
// 请求头或表单字段提取 CSRF 令牌。
func csrfToken(config auth.SessionConfig, r *http.Request) string {
	if r == nil {
		return ""
	}
	if token := r.Header.Get(config.CSRFHeader); token != "" {
		return token
	}
	if r.Form != nil {
		return r.Form.Get(config.CSRFParam)
	}
	if err := r.ParseForm(); err == nil {
		return r.Form.Get(config.CSRFParam)
	}
	return ""
}

// httpCookie converts the transport-neutral session cookie. | httpCookie 转换与传输无关的会话 Cookie。
func httpCookie(cookie *auth.SessionCookie) *http.Cookie {
	if cookie == nil {
		return &http.Cookie{MaxAge: -1}
	}
	return &http.Cookie{
		Name:     cookie.Name,
		Value:    cookie.Value,
		Path:     cookie.Path,
		Domain:   cookie.Domain,
		Expires:  cookie.Expires,
		MaxAge:   cookie.MaxAge,
		HttpOnly: cookie.HTTPOnly,
		Secure:   cookie.Secure,
		SameSite: httpSameSite(cookie.SameSite),
	}
}

// httpSameSite maps the transport-neutral SameSite mode. | httpSameSite 映射与传输无关的 SameSite 模式。
func httpSameSite(mode auth.SameSite) http.SameSite {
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

// withSessionAndPrincipal stores session and principal in ctx. | withSessionAndPrincipal 把 session
// 与 principal 存入 ctx。
func withSessionAndPrincipal(ctx context.Context, session *auth.Session, principal *auth.Principal) context.Context {
	return auth.ContextWithSession(auth.ContextWithPrincipal(ctx, principal), session)
}

// sessionUnavailable reports whether err means the request carries no usable session. | sessionUnavailable
// 报告 err 是否表示请求没有可用会话。
func sessionUnavailable(err error) bool {
	return errors.Is(err, auth.ErrSessionNotFound) ||
		errors.Is(err, auth.ErrSessionExpired) ||
		errors.Is(err, auth.ErrSessionRevoked)
}

// sessionStatus maps a session failure to the response status. | sessionStatus 把会话失败映射为响应状态码。
func sessionStatus(err error) int {
	if errors.Is(err, auth.ErrForbidden) {
		return http.StatusForbidden
	}
	return http.StatusUnauthorized
}

// writeSessionHTTPError renders a session failure for net/http. | writeSessionHTTPError 为 net/http
// 渲染会话失败。
func writeSessionHTTPError(w http.ResponseWriter, err error) {
	status := sessionStatus(err)
	if status == http.StatusForbidden {
		writeHTTPError(w, status, "forbidden")
		return
	}
	writeHTTPError(w, status, "unauthorized")
}
