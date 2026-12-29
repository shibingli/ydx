package cas

import (
	"errors"
	"html"
	"net/http"
	"strings"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
	"github.com/shibingli/ydx/errs"
)

// logoutRequestParameter is the CAS form parameter carrying a SAML logout request. | logoutRequestParameter
// 是携带 SAML 登出请求的 CAS 表单参数。
const logoutRequestParameter = "logoutRequest"

// Logout serves GET /logout and POST /logout. | Logout 提供 GET /logout 与 POST /logout。
//
// Browser logout (no logoutRequest parameter) destroys the TGT carried by the TGC cookie, every
// ticket derived from it, and every recorded service session, then expires the cookie. When the
// ServiceRegistry also registers front-channel logout URLs (see FrontChannelLogoutResolver), the
// answer is a page that loads one hidden frame per distinct registered URL; otherwise the browser is
// redirected immediately when the optional service or url parameter names a registered service.
// An unregistered target is ignored rather than followed. | 浏览器登出（不带 logoutRequest 参数）
// 销毁 TGC Cookie 携带的 TGT、由它派生的全部票据以及全部已记录的服务会话，然后过期 Cookie。当
// ServiceRegistry 还登记了前端登出 URL（见 FrontChannelLogoutResolver）时，响应是一个为每个不同
// 已注册 URL 加载一个隐藏框架的页面；否则，可选的 service 或 url 参数指向已注册服务时浏览器立即被
// 重定向。未注册的目标会被忽略而不是跟随。
//
// Back-channel logout (a logoutRequest parameter, sent by a service as SAML 1.1 LogoutRequest POST)
// revokes the named session family and notifies the other participating services. | 后端登出（服务以
// SAML 1.1 LogoutRequest POST 发送的 logoutRequest 参数）撤销指定会话族并通知其它参与服务。
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil {
		http.Error(w, "cas server is not configured", http.StatusInternalServerError)
		return
	}
	if !h.methodAllowed(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	if r.Method == http.MethodPost {
		// Bound the form before parsing so an oversized logoutRequest cannot exhaust memory. | 解析
		// 前限制表单大小，避免超大的 logoutRequest 耗尽内存。
		r.Body = http.MaxBytesReader(w, r.Body, corecas.MaxProtocolBody)
		if err := r.ParseForm(); err != nil {
			status := http.StatusBadRequest
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			h.fail(w, r, status, errs.WrapDetail(err, corecas.ErrInvalidRequest, "cannot parse logout form | 无法解析登出表单"))
			return
		}
	}
	if value, ok := logoutRequestValue(r); ok {
		if len(value) > corecas.MaxProtocolBody {
			h.fail(w, r, http.StatusRequestEntityTooLarge, corecas.ErrInvalidLogoutRequest)
			return
		}
		if err := h.server.ProcessLogoutRequest(r.Context(), value); err != nil {
			h.fail(w, r, http.StatusBadRequest, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		return
	}
	target := h.server.LogoutTarget(r.Context(), r.URL.Query(), r.PostForm)
	outcome, err := h.server.Logout(r.Context(), h.tgtCookie(r), target)
	if err != nil {
		h.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if outcome == nil {
		h.fail(w, r, http.StatusInternalServerError, corecas.ErrInvalidResponse)
		return
	}
	if cookie := httpCookie(outcome.Cookie); cookie != nil {
		http.SetCookie(w, cookie)
	}
	if len(outcome.FrontChannelTargets) > 0 {
		h.renderFrontChannelLogoutPage(w, outcome.FrontChannelTargets, outcome.ContinueURL)
		return
	}
	if outcome.RedirectURL != "" {
		http.Redirect(w, r, outcome.RedirectURL, http.StatusFound)
		return
	}
	h.renderLoggedOutPage(w)
}

// logoutRequestValue returns the logout request carried by r. A logoutRequest form field or query
// parameter is recognized on both GET and POST. The boolean reports presence, so an empty value can be
// rejected as malformed instead of being mistaken for an ordinary logout. | logoutRequestValue 返回 r
// 携带的登出请求。GET 与 POST 都会识别 logoutRequest 表单字段或查询参数。布尔值报告是否存在，使空值
// 能被当作格式错误拒绝，而不会被误认为普通登出。
func logoutRequestValue(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	if r.Method == http.MethodPost {
		if values, ok := r.PostForm[logoutRequestParameter]; ok {
			if len(values) == 0 {
				return "", true
			}
			return values[0], true
		}
	}
	if r.URL != nil {
		if values, ok := r.URL.Query()[logoutRequestParameter]; ok {
			if len(values) == 0 {
				return "", true
			}
			return values[0], true
		}
	}
	return "", false
}

// renderLoggedOutPage writes the built-in sign-out confirmation page. | renderLoggedOutPage 写出内置的退出确认页面。
func (h *Handler) renderLoggedOutPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	issuer := h.server.Config().Issuer
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
	b.WriteString("<title>Signed out | 已退出</title><style>")
	b.WriteString("body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f6f8;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}")
	b.WriteString("main{background:#fff;padding:2rem;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,.12);width:min(22rem,90vw);text-align:center}")
	if issuer != "" {
		b.WriteString(".meta{color:#5b6470;font-size:.75rem;margin-top:1rem}")
	}
	b.WriteString("</style></head><body><main>")
	b.WriteString("<h1>Signed out | 已退出</h1>")
	b.WriteString("<p>You have been signed out of the central authentication service. | 你已退出中央认证服务。</p>")
	if issuer != "" {
		b.WriteString("<p class=\"meta\">")
		b.WriteString(html.EscapeString(issuer))
		b.WriteString("</p>")
	}
	b.WriteString("</main></body></html>")
	_, _ = w.Write([]byte(b.String()))
}
