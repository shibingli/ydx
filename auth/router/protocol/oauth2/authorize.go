package oauth2

import (
	"crypto/sha256"
	"errors"
	htmlstd "html"
	"net/http"
	"net/url"
	"strings"

	"github.com/shibingli/ydx/auth"
	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
)

// errResponseWritten stops the handler after a nested handler already wrote the response. |
// errResponseWritten 在嵌套处理器已写入响应后终止当前处理器。
var errResponseWritten = errs.New("oauth2: response already written | oauth2：响应已写入")

// Authorize is the authorization endpoint. | Authorize 是授权端点。
func (h *Handler) Authorize(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil || r == nil {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		h.writeOAuthError(w, r, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method))
		return
	}
	raw, err := h.authorizationValues(w, r)
	if err != nil {
		h.writeOAuthError(w, r, err)
		return
	}
	req, err := h.server.LoadAuthorizationRequest(r.Context(), raw)
	if err != nil {
		h.writeOAuthError(w, r, err)
		return
	}
	if err := h.server.ValidateAuthorizationRequest(req); err != nil {
		h.writeAuthorizationError(w, r, req, err)
		return
	}
	principal, err := h.authorizeUser(w, r, req)
	if err != nil {
		if errors.Is(err, errResponseWritten) {
			return
		}
		h.writeAuthorizationError(w, r, req, err)
		return
	}
	granted, err := h.consent(w, r, req, principal)
	if err != nil {
		if errors.Is(err, errResponseWritten) {
			return
		}
		h.writeAuthorizationError(w, r, req, err)
		return
	}
	scopes, err := h.server.ConsentScopes(req, granted)
	if err != nil {
		h.writeAuthorizationError(w, r, req, err)
		return
	}
	response, err := h.server.CompleteAuthorization(r.Context(), req, principal, scopes, certThumbprint(r))
	if err != nil {
		h.writeAuthorizationError(w, r, req, err)
		return
	}
	h.writeAuthorizationResponse(w, r, response)
}

// authorizationValues extracts GET or form parameters without mutating the request. |
// authorizationValues 提取 GET 或表单参数且不修改请求。
func (h *Handler) authorizationValues(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	switch r.Method {
	case http.MethodGet:
		return r.URL.Query(), nil
	case http.MethodPost:
		contentType := strings.ToLower(r.Header.Get("Content-Type"))
		if !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
			return nil, errs.Detail(coreoauth2.ErrInvalidRequest, "authorization POST requires application/x-www-form-urlencoded | 授权 POST 需要 application/x-www-form-urlencoded")
		}
		limitFormBody(w, r, h.opts.MaxFormBodyBytes)
		if err := r.ParseForm(); err != nil {
			return nil, errs.Wrap(err, coreoauth2.ErrInvalidRequest)
		}
		return r.PostForm, nil
	default:
		return nil, errs.Detail(coreoauth2.ErrInvalidRequest, "method %[1]s not allowed | 不允许方法 %[1]s", r.Method)
	}
}

// authorizeUser resolves the resource owner. | authorizeUser 解析资源所有者。
func (h *Handler) authorizeUser(w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest) (*auth.Principal, error) {
	if h.opts.Authenticator == nil {
		return nil, h.handleLoginRequired(w, r, req, errs.Detail(coreoauth2.ErrLoginRequired, "no authenticator configured | 未配置认证器"))
	}
	principal, err := h.opts.Authenticator.Authenticate(r.Context(), w, r, req)
	if err != nil {
		if errors.Is(err, errResponseWritten) {
			return nil, err
		}
		if errors.Is(err, coreoauth2.ErrLoginRequired) {
			return nil, h.handleLoginRequired(w, r, req, err)
		}
		return nil, err
	}
	if principal == nil {
		return nil, h.handleLoginRequired(w, r, req, coreoauth2.ErrLoginRequired)
	}
	if err := h.server.RequireRecentLogin(req, principal); err != nil {
		return nil, h.handleLoginRequired(w, r, req, err)
	}
	return principal, nil
}

// handleLoginRequired redirects to the login page, renders it or returns the protocol error. |
// handleLoginRequired 跳转到登录页、渲染它或返回协议错误。
func (h *Handler) handleLoginRequired(w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest, cause error) error {
	if req.HasPrompt("none") {
		return coreoauth2.NewError(coreoauth2.ErrorLoginRequired, "login is required | 需要登录")
	}
	if h.opts.LoginHandler != nil {
		h.opts.LoginHandler(w, r)
		return errResponseWritten
	}
	if h.opts.LoginURL != "" {
		location, err := url.Parse(h.opts.LoginURL)
		if err != nil {
			return errs.Wrap(err, coreoauth2.ErrInvalidConfig)
		}
		raw, err := h.authorizationValues(w, r)
		if err != nil {
			return err
		}
		returnTo := h.server.Endpoint(h.server.Config().AuthorizationPath)
		if encoded := raw.Encode(); encoded != "" {
			returnTo += "?" + encoded
		}
		query := location.Query()
		query.Set("return_to", returnTo)
		location.RawQuery = query.Encode()
		http.Redirect(w, r, location.String(), http.StatusFound)
		return errResponseWritten
	}
	_ = cause
	return coreoauth2.NewError(coreoauth2.ErrorLoginRequired, "login is required | 需要登录")
}

// consent applies the consent handler and returns the granted scopes. A nil result keeps the
// requested scopes. | consent 应用同意处理器并返回授予作用域。nil 结果保留请求作用域。
func (h *Handler) consent(w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest, principal *auth.Principal) ([]string, error) {
	if h.opts.Consent == nil || req.Client.SkipConsent {
		return req.Scopes, nil
	}
	granted, err := h.opts.Consent.Consent(r.Context(), w, r, req, principal)
	if err != nil {
		if errors.Is(err, errResponseWritten) {
			return nil, err
		}
		if errors.Is(err, coreoauth2.ErrConsentRequired) && req.HasPrompt("none") {
			return nil, coreoauth2.NewError(coreoauth2.ErrorConsentRequired, "consent is required | 需要授权同意")
		}
		return nil, err
	}
	if granted == nil {
		// A configured consent handler that returns no scopes denies the request. | 已配置的同意
		// 处理器返回空作用域表示拒绝请求。
		return []string{}, nil
	}
	return granted, nil
}

// certThumbprint returns the RFC 8705 x5t#S256 thumbprint of the peer certificate. | certThumbprint
// 返回对端证书的 RFC 8705 x5t#S256 指纹。
func certThumbprint(r *http.Request) string {
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// writeAuthorizationResponse delivers response using its response mode. | writeAuthorizationResponse
// 使用响应的响应模式投递响应。
func (h *Handler) writeAuthorizationResponse(w http.ResponseWriter, r *http.Request, response *coreoauth2.AuthorizationResponse) {
	if response == nil {
		return
	}
	location, err := url.Parse(response.RedirectURI)
	if err != nil {
		h.writeOAuthError(w, r, errs.Wrap(err, coreoauth2.ErrInvalidRequest))
		return
	}
	switch response.ResponseMode {
	case coreoauth2.ResponseModeFormPost:
		writeFormPost(w, response.RedirectURI, response.Params)
	case coreoauth2.ResponseModeFragment:
		// Assign Fragment rather than RawFragment: URL.String ignores RawFragment when Fragment
		// is empty, which would silently drop every implicit/hybrid response parameter. | 赋值
		// Fragment 而非 RawFragment：当 Fragment 为空时 URL.String 会忽略 RawFragment，
		// 从而静默丢弃所有隐式/混合响应参数。
		location.Fragment = response.Params.Encode()
		http.Redirect(w, r, location.String(), http.StatusFound)
	default:
		query := location.Query()
		for key, values := range response.Params {
			for _, value := range values {
				query.Set(key, value)
			}
		}
		location.RawQuery = query.Encode()
		http.Redirect(w, r, location.String(), http.StatusFound)
	}
}

// writeAuthorizationError redirects an error to the client when the redirect URI is trustworthy. |
// writeAuthorizationError 在重定向 URI 可信时把错误重定向给客户端。
func (h *Handler) writeAuthorizationError(w http.ResponseWriter, r *http.Request, req *coreoauth2.AuthorizationRequest, err error) {
	response, ok := h.server.AuthorizationErrorResponse(r.Context(), req, err)
	if !ok {
		h.writeOAuthError(w, r, err)
		return
	}
	h.writeAuthorizationResponse(w, r, response)
}

// writeFormPost writes an auto-submitting HTML form. | writeFormPost 写入自动提交的 HTML 表单。
func writeFormPost(w http.ResponseWriter, action string, params url.Values) {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>Continue</title></head><body>")
	b.WriteString("<form id=\"f\" method=\"post\" action=\"")
	b.WriteString(htmlstd.EscapeString(action))
	b.WriteString("\">")
	for key, values := range params {
		for _, value := range values {
			b.WriteString("<input type=\"hidden\" name=\"")
			b.WriteString(htmlstd.EscapeString(key))
			b.WriteString("\" value=\"")
			b.WriteString(htmlstd.EscapeString(value))
			b.WriteString("\">")
		}
	}
	b.WriteString("</form><script>document.getElementById('f').submit()</script></body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
