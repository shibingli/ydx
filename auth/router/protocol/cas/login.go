package cas

import (
	"errors"
	"html"
	"net/http"
	"strings"

	"github.com/shibingli/ydx/auth"
	corecas "github.com/shibingli/ydx/auth/protocol/cas"
	"github.com/shibingli/ydx/errs"
)

// csrfField is the login form field holding the CSRF token. | csrfField 是保存 CSRF 令牌的登录表单字段。
const csrfField = "csrf_token"

// Login serves GET /login and POST /login. | Login 提供 GET /login 与 POST /login。
//
// GET renders the login form, or redirects with a fresh service ticket when a valid TGC is present.
// POST verifies the submitted credentials, rotates the TGT, sets the TGC cookie and redirects to
// the service with a ticket parameter. gateway=true returns to the service without a ticket when no
// valid TGT exists; renew=true forces re-authentication. | GET 渲染登录表单，或在存在有效 TGC 时携带
// 新的服务票据重定向。POST 校验提交的凭据、轮换 TGT、设置 TGC Cookie，并携带 ticket 参数重定向到服务。
// gateway=true 在没有有效 TGT 时返回服务而不带票据；renew=true 强制重新认证。
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil {
		http.Error(w, "cas server is not configured", http.StatusInternalServerError)
		return
	}
	if !h.methodAllowed(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	if r.Method == http.MethodPost {
		h.loginSubmit(w, r)
		return
	}
	h.loginPage(w, r)
}

// loginPage handles GET /login. | loginPage 处理 GET /login。
func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	params := corecas.ParseLoginParams(r.URL.Query())
	outcome, err := h.server.Login(r.Context(), corecas.LoginInput{
		Params:      params,
		TGTID:       h.tgtCookie(r),
		RequestPath: r.URL.Path,
	})
	if err != nil {
		h.fail(w, r, loginStatus(err), err)
		return
	}
	h.renderOutcome(w, r, outcome)
}

// loginSubmit handles POST /login. | loginSubmit 处理 POST /login。
func (h *Handler) loginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, corecas.MaxProtocolBody)
	if err := r.ParseForm(); err != nil {
		h.fail(w, r, http.StatusBadRequest, errs.WrapDetail(err, corecas.ErrInvalidRequest, "cannot parse login form | 无法解析登录表单"))
		return
	}
	params := corecas.ParseLoginParams(r.Form)
	if params.Service != "" && !h.server.AllowsService(r.Context(), params.Service) {
		h.fail(w, r, http.StatusBadRequest, corecas.ErrServiceNotRegistered)
		return
	}
	if h.options.CSRFProtector != nil && !h.options.CSRFProtector.Verify(r) {
		h.renderLoginError(w, r, params, http.StatusForbidden, "The form expired, please try again | 表单已过期，请重试")
		return
	}
	outcome, err := h.server.LoginSubmit(r.Context(), corecas.LoginInput{
		Client: &auth.ClientInfo{
			IP:        r.RemoteAddr,
			UserAgent: r.UserAgent(),
			DeviceID:  r.Header.Get("X-Device-ID"),
		},
		Params:      params,
		TGTID:       h.tgtCookie(r),
		RequestPath: r.URL.Path,
	})
	if err != nil {
		h.fail(w, r, loginStatus(err), err)
		return
	}
	h.renderOutcome(w, r, outcome)
}

// renderOutcome renders a login outcome page or redirect. | renderOutcome 渲染登录结果页面或重定向。
func (h *Handler) renderOutcome(w http.ResponseWriter, r *http.Request, outcome *corecas.LoginOutcome) {
	if outcome == nil {
		h.fail(w, r, http.StatusInternalServerError, corecas.ErrInvalidResponse)
		return
	}
	if outcome.Page != nil {
		h.applyCSRF(r, outcome.Page)
		h.renderLoginPage(w, outcome.Page)
		return
	}
	if cookie := httpCookie(outcome.Cookie); cookie != nil {
		http.SetCookie(w, cookie)
	}
	http.Redirect(w, r, outcome.RedirectURL, http.StatusFound)
}

// renderLoginError renders the login form with an error message. | renderLoginError 渲染带错误提示的登录表单。
func (h *Handler) renderLoginError(w http.ResponseWriter, r *http.Request, params corecas.LoginParams, status int, message string) {
	page := &corecas.LoginPageData{
		Status:     status,
		Action:     h.loginAction(r),
		Service:    params.Service,
		Renew:      params.Renew,
		Gateway:    params.Gateway,
		Warn:       params.Warn,
		RememberMe: params.RememberMe,
		Username:   params.Username,
		Error:      message,
		Issuer:     h.server.Config().Issuer,
	}
	h.applyCSRF(r, page)
	h.renderLoginPage(w, page)
}

// loginAction returns the login form target. | loginAction 返回登录表单目标。
func (h *Handler) loginAction(r *http.Request) string {
	if config := h.server.Config(); config.LoginURL != "" {
		return config.LoginURL
	}
	return r.URL.Path
}

// applyCSRF adds the current CSRF token to page. | applyCSRF 把当前 CSRF 令牌加入 page。
func (h *Handler) applyCSRF(r *http.Request, page *corecas.LoginPageData) {
	if page == nil || h.options.CSRFProtector == nil {
		return
	}
	page.CSRF = h.options.CSRFProtector.Token(r)
}

// tgtCookie returns the TGC cookie value presented by the browser. | tgtCookie 返回浏览器提交的 TGC Cookie 值。
func (h *Handler) tgtCookie(r *http.Request) string {
	if r == nil || h.server == nil {
		return ""
	}
	cookie, err := r.Cookie(h.server.Config().CookieConfig.Name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// renderLoginPage renders data through the configured renderer or the built-in page. | renderLoginPage
// 通过配置的渲染器或内置页面渲染 data。
func (h *Handler) renderLoginPage(w http.ResponseWriter, data *corecas.LoginPageData) {
	if data.Status == 0 {
		data.Status = http.StatusOK
	}
	if h.options.LoginPageRenderer != nil {
		h.options.LoginPageRenderer(w, data)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(data.Status)
	if data.LoggedIn {
		h.writeLoggedInPage(w, data)
		return
	}
	h.writeLoginForm(w, data)
}

// writeLoginForm writes the built-in bilingual login page. | writeLoginForm 写出内置中英双语登录页面。
func (h *Handler) writeLoginForm(w http.ResponseWriter, data *corecas.LoginPageData) {
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
	b.WriteString("<title>Sign in | 登录</title><style>")
	b.WriteString("body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f6f8;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}")
	b.WriteString("main{background:#fff;padding:2rem;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,.12);width:min(22rem,90vw)}")
	b.WriteString("h1{font-size:1.25rem;margin:0 0 1rem}label{display:block;font-size:.875rem;margin:.75rem 0 .25rem}")
	b.WriteString("input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:.5rem;border:1px solid #c4c9cf;border-radius:4px}")
	b.WriteString("button{width:100%;margin-top:1.25rem;padding:.6rem;border:0;border-radius:4px;background:#1f6feb;color:#fff;font-size:1rem;cursor:pointer}")
	b.WriteString(".error{background:#fdecea;color:#8a1c1c;padding:.6rem;border-radius:4px;font-size:.875rem;margin-bottom:.5rem}")
	b.WriteString(".meta{color:#5b6470;font-size:.75rem;margin-top:1rem}</style></head><body><main>")
	b.WriteString("<h1>Sign in | 登录</h1>")
	if data.Issuer != "" {
		b.WriteString("<p class=\"meta\">")
		b.WriteString(html.EscapeString(data.Issuer))
		b.WriteString("</p>")
	}
	if data.Error != "" {
		b.WriteString("<p class=\"error\">")
		b.WriteString(html.EscapeString(data.Error))
		b.WriteString("</p>")
	}
	action := data.Action
	if action == "" {
		action = "/login"
	}
	b.WriteString("<form method=\"post\" action=\"")
	b.WriteString(html.EscapeString(action))
	b.WriteString("\">")
	writeHiddenInput(&b, "service", data.Service)
	if data.Renew {
		writeHiddenInput(&b, "renew", "true")
	}
	if data.Gateway {
		writeHiddenInput(&b, "gateway", "true")
	}
	if data.Warn {
		writeHiddenInput(&b, "warn", "true")
	}
	if data.CSRF != "" {
		writeHiddenInput(&b, csrfField, data.CSRF)
	}
	b.WriteString("<label for=\"username\">Username | 用户名</label>")
	b.WriteString("<input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" autofocus required value=\"")
	b.WriteString(html.EscapeString(data.Username))
	b.WriteString("\">")
	b.WriteString("<label for=\"password\">Password | 口令</label>")
	b.WriteString("<input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>")
	b.WriteString("<label><input name=\"rememberMe\" type=\"checkbox\" value=\"true\"")
	if data.RememberMe {
		b.WriteString(" checked")
	}
	b.WriteString("> Remember me | 保持登录</label>")
	b.WriteString("<button type=\"submit\">Sign in | 登录</button>")
	b.WriteString("</form></main></body></html>")
	_, _ = w.Write([]byte(b.String()))
}

// writeLoggedInPage writes the built-in already-signed-in page. | writeLoggedInPage 写出内置已登录页面。
func (h *Handler) writeLoggedInPage(w http.ResponseWriter, data *corecas.LoginPageData) {
	name := ""
	if data.Principal != nil {
		name = data.Principal.DisplayName
		if name == "" {
			name = principalIdentifier(data.Principal)
		}
	}
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
	b.WriteString("<title>Signed in | 已登录</title><style>")
	b.WriteString("body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f6f8;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}")
	b.WriteString("main{background:#fff;padding:2rem;border-radius:8px;box-shadow:0 2px 12px rgba(0,0,0,.12);width:min(22rem,90vw);text-align:center}")
	b.WriteString("a{display:inline-block;margin-top:1rem;color:#1f6feb}</style></head><body><main>")
	b.WriteString("<h1>Signed in | 已登录</h1>")
	if name != "" {
		b.WriteString("<p>")
		b.WriteString(html.EscapeString(name))
		b.WriteString("</p>")
	}
	b.WriteString("<a href=\"logout\">Sign out | 退出登录</a>")
	b.WriteString("</main></body></html>")
	_, _ = w.Write([]byte(b.String()))
}

// writeHiddenInput writes an escaped hidden form input. | writeHiddenInput 写出转义后的隐藏表单字段。
func writeHiddenInput(b *strings.Builder, name, value string) {
	if value == "" {
		return
	}
	b.WriteString("<input type=\"hidden\" name=\"")
	b.WriteString(html.EscapeString(name))
	b.WriteString("\" value=\"")
	b.WriteString(html.EscapeString(value))
	b.WriteString("\">")
}

// principalIdentifier returns the display identifier of p. | principalIdentifier 返回 p 的展示标识。
func principalIdentifier(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if p.Username != "" {
		return p.Username
	}
	return p.Subject
}

// loginStatus maps a login operation error to an HTTP status. | loginStatus 把登录操作错误映射为 HTTP 状态码。
func loginStatus(err error) int {
	switch {
	case errors.Is(err, corecas.ErrServiceNotRegistered), errors.Is(err, corecas.ErrInvalidService),
		errors.Is(err, corecas.ErrInvalidRequest):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
